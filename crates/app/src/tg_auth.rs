//! Telegram authentication UI (Phone OTP -> 2FA password, native QR code login, loading/error/
//! offline states) and Logout confirmation dialog (with pending `Upload Queue` loss warning) for
//! ARC Drive.
//!
//! Decoupled from `arke_remote::tg_ffi` and `tg_store` via [`TgAuthBridge`] so the UI compiles,
//! renders, and tests independently, ready to be wired directly to TDLib and SQLite in Wave 2.

pub mod qr;

use std::sync::Arc;
use std::time::Duration;

use gpui::{
    AnyElement, App, Bounds, ClickEvent, Context, Entity, EventEmitter, FocusHandle, Focusable,
    KeyBinding, Pixels, SharedString, Subscription, Task, Window, actions, canvas, div, point,
    prelude::*, px, size, svg,
};
use rust_i18n::t;

use self::qr::QrMatrix;
use crate::a11y::A11yExt as _;
use crate::assets::Icon;
use crate::components::{
    Button, ButtonSize, ButtonVariant, Dialog, DialogButtons, DialogWidth, Link, Segmented,
    error_line, field, segment,
};
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{self, UiFont as _};

actions!(
    tg_auth,
    [
        /// Cancels Telegram sign-in.
        TgAuthCancel,
        /// Cancels the ARC Drive logout confirmation dialog.
        TgLogoutCancel
    ]
);

const AUTH_CONTEXT: &str = "TgAuthView";
const LOGOUT_CONTEXT: &str = "TgLogoutDialog";

/// Registers keyboard shortcuts for the Telegram authentication view and logout dialog.
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("escape", TgAuthCancel, Some(AUTH_CONTEXT)),
        KeyBinding::new("escape", TgLogoutCancel, Some(LOGOUT_CONTEXT)),
    ]);
}

/// Width of the standalone Telegram sign-in panel.
fn auth_panel_w() -> Pixels {
    theme::dialog_w()
}

/// Side length of the rendered QR code square (including its 4-module quiet zone).
fn qr_box_size() -> Pixels {
    theme::scaled_px(216.)
}

/// Snapshot of the current Telegram authentication state reported by the backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TgAuthState {
    /// Initializing TDLib or connecting to Telegram servers.
    Loading,
    /// Downloading and verifying the TDLib shared library (`tdjson.dll` / `libtdjson.so`).
    SettingUpEngine,
    /// TDLib shared library (`tdjson.dll` / `libtdjson.so`) is missing and needs to be installed
    /// or downloaded before connecting to Telegram.
    LibraryMissing {
        /// Optional diagnostic detail explaining why loading or downloading failed.
        reason: Option<String>,
    },
    /// Network is unavailable; offline browsing of the local `Metadata Cache` remains possible.
    Offline {
        /// Optional diagnostic detail for the user.
        reason: Option<String>,
    },
    /// Waiting for an international phone number (or switching to QR code login).
    WaitPhoneNumber,
    /// Waiting for another signed-in Telegram device to scan the login QR code URI.
    WaitQrCode {
        /// The `tg://login?token=...` URI to render as a QR code.
        link: String,
    },
    /// Waiting for the one-time verification code sent by Telegram.
    WaitCode {
        /// Display destination where the code was sent (e.g. phone number).
        destination: String,
    },
    /// Waiting for the user's Telegram two-step verification (2FA) cloud password.
    WaitPassword {
        /// Optional password hint configured on the Telegram account.
        hint: Option<String>,
    },
    /// Authenticated and ready to mount the user's `Drive Channel` (`tg://drive`).
    Ready {
        /// Display name, username, or phone number of the signed-in account.
        account_label: String,
    },
}

/// Errors returned by [`TgAuthBridge`] calls.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TgAuthError {
    /// Network is offline or Telegram servers are unreachable.
    #[error("{0}")]
    Offline(String),
    /// Invalid phone number, verification code, or 2FA password.
    #[error("{0}")]
    InvalidInput(String),
    /// Telegram rate-limited the request (`FLOOD_WAIT`).
    #[error("{message}")]
    RateLimited {
        /// Human-readable description.
        message: String,
        /// Seconds until retry is permitted.
        retry_after_secs: u32,
    },
    /// Unexpected TDLib or local storage failure.
    #[error("{0}")]
    Backend(String),
}

impl TgAuthError {
    fn display_message(&self) -> String {
        match self {
            Self::RateLimited {
                retry_after_secs, ..
            } => t!("tg_auth.rate_limited", seconds = retry_after_secs).into_owned(),
            Self::Offline(msg) | Self::InvalidInput(msg) | Self::Backend(msg) => {
                if msg.trim().is_empty() {
                    t!("tg_auth.failed").into_owned()
                } else {
                    msg.clone()
                }
            }
        }
    }
}

/// Decoupled bridge between the GPUI Telegram Auth UI and the TDLib + SQLite backend.
///
/// Implemented over `arke_remote::tg_ffi` and `arke_remote::tg_store` during integration, and
/// backed by deterministic fakes in tests.
pub trait TgAuthBridge: Send + Sync + 'static {
    /// Reads the current authentication state from the backend.
    fn auth_state(&self) -> Result<TgAuthState, TgAuthError>;

    /// Submits an international phone number (e.g. `"+15550100199"`) to request an OTP code.
    fn submit_phone(&self, phone: &str) -> Result<TgAuthState, TgAuthError>;

    /// Requests a fresh Telegram QR code login link (`tg://login?token=...`).
    fn request_qr_code(&self) -> Result<TgAuthState, TgAuthError>;

    /// Polls the current QR code login status for confirmation on another device.
    fn poll_qr_status(&self) -> Result<TgAuthState, TgAuthError>;

    /// Submits the OTP verification code sent to Telegram or SMS.
    fn submit_code(&self, code: &str) -> Result<TgAuthState, TgAuthError>;

    /// Submits the Telegram two-step verification (2FA) cloud password.
    fn submit_password(&self, password: &str) -> Result<TgAuthState, TgAuthError>;

    /// Returns the number of pending items currently waiting in the durable `Upload Queue`.
    fn pending_upload_count(&self) -> Result<usize, TgAuthError>;

    /// Logs out of Telegram and wipes per-account local storage (`Metadata Cache`,
    /// `Content Cache`, `Upload Queue`, and TDLib session).
    fn log_out_and_wipe(&self) -> Result<(), TgAuthError>;

    /// Attempts to locate or download the TDLib shared library (`tdjson.dll` / `libtdjson.so`)
    /// and re-initialize the Telegram backend.
    fn setup_library(&self) -> Result<TgAuthState, TgAuthError> {
        self.auth_state()
    }

    /// Whether a verified local offline `Metadata Cache` exists so offline browsing can work.
    fn has_offline_cache(&self) -> bool {
        false
    }
}

/// Active login method tab in [`TgAuthView`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TgAuthTab {
    /// Sign in with phone number -> OTP code -> optional 2FA password.
    #[default]
    Phone,
    /// Sign in by scanning a `tg://login?token=...` QR code from another Telegram device.
    QrCode,
}

/// Events emitted by [`TgAuthView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TgAuthEvent {
    /// Sign-in completed; the workspace can open the user's `Drive Channel`.
    Authenticated {
        /// Display label of the signed-in Telegram account.
        account_label: String,
    },
    /// User dismissed or cancelled authentication.
    Cancelled,
    /// User chose to browse cached metadata while offline.
    ContinueOffline,
}

/// Automatic polling interval while displaying a QR login code.
const QR_AUTO_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// GPUI view driving Telegram sign-in (Phone OTP, 2FA password, QR code, loading, error, offline).
pub struct TgAuthView {
    bridge: Arc<dyn TgAuthBridge>,
    focus: FocusHandle,
    tab: TgAuthTab,
    state: TgAuthState,
    phone: Entity<TextInput>,
    code: Entity<TextInput>,
    password: Entity<TextInput>,
    qr_matrix: Option<Arc<QrMatrix>>,
    busy: bool,
    notice: Option<SharedString>,
    error: Option<SharedString>,
    qr_poll_task: Option<Task<()>>,
    _inputs: Vec<Subscription>,
}

impl EventEmitter<TgAuthEvent> for TgAuthView {}

impl Focusable for TgAuthView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl TgAuthView {
    /// Creates a new Telegram authentication view backed by `bridge`.
    ///
    /// Starts in `initial_state` (pass [`TgAuthState::Loading`] to query `bridge.auth_state()`
    /// immediately on a background thread, or a concrete state when already known).
    pub fn new(
        bridge: Arc<dyn TgAuthBridge>,
        initial_state: TgAuthState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let phone = cx
            .new(|cx| TextInput::new(t!("tg_auth.phone_placeholder").into_owned(), cx).key_stop());
        let code =
            cx.new(|cx| TextInput::new(t!("tg_auth.code_placeholder").into_owned(), cx).key_stop());
        let password = cx.new(|cx| {
            let mut input = TextInput::new("", cx).key_stop();
            input.set_masked(true, cx);
            input
        });
        let inputs = [&phone, &code, &password]
            .into_iter()
            .map(|input| cx.subscribe_in(input, window, Self::on_input))
            .collect();

        let (tab, qr_matrix) = match &initial_state {
            TgAuthState::WaitQrCode { link } => {
                (TgAuthTab::QrCode, QrMatrix::encode(link).ok().map(Arc::new))
            }
            _ => (TgAuthTab::Phone, None),
        };
        let needs_initial_load = matches!(initial_state, TgAuthState::Loading);

        let first_focus = match &initial_state {
            TgAuthState::WaitPhoneNumber => phone.focus_handle(cx),
            TgAuthState::WaitCode { .. } => code.focus_handle(cx),
            TgAuthState::WaitPassword { .. } => password.focus_handle(cx),
            _ => cx.focus_handle(),
        };
        let focus = cx.focus_handle();
        if matches!(
            initial_state,
            TgAuthState::WaitPhoneNumber
                | TgAuthState::WaitCode { .. }
                | TgAuthState::WaitPassword { .. }
        ) {
            window.focus(&first_focus, cx);
        } else {
            window.focus(&focus, cx);
        }

        let mut this = Self {
            bridge,
            focus,
            tab,
            state: initial_state,
            phone,
            code,
            password,
            qr_matrix,
            busy: needs_initial_load,
            notice: None,
            error: None,
            qr_poll_task: None,
            _inputs: inputs,
        };
        if needs_initial_load {
            this.refresh_state(cx);
        } else if matches!(this.state, TgAuthState::WaitQrCode { .. }) {
            this.schedule_qr_poll(cx);
        }
        this
    }

    /// Sets an informational banner above the form (e.g. when a previous session expired or was
    /// signed out on another device).
    pub fn set_notice(&mut self, notice: Option<SharedString>, cx: &mut Context<Self>) {
        self.notice = notice;
        cx.notify();
    }

    /// Current authentication state shown by the view.
    pub const fn state(&self) -> &TgAuthState {
        &self.state
    }

    /// Currently active sign-in tab (`Phone` or `QrCode`).
    pub const fn tab(&self) -> TgAuthTab {
        self.tab
    }

    /// Whether an async backend request is currently running.
    pub const fn is_busy(&self) -> bool {
        self.busy
    }

    /// Current validation or backend error message, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// The generated QR code matrix when on the QR login step.
    pub fn qr_matrix(&self) -> Option<&QrMatrix> {
        self.qr_matrix.as_deref()
    }

    /// The phone number input entity (for tests and accessibility focus wiring).
    pub fn phone_input(&self) -> &Entity<TextInput> {
        &self.phone
    }

    /// The verification code input entity.
    pub fn code_input(&self) -> &Entity<TextInput> {
        &self.code
    }

    /// The 2FA cloud password input entity.
    pub fn password_input(&self) -> &Entity<TextInput> {
        &self.password
    }

    /// Clears the masked 2FA password field from memory.
    fn clear_password(&mut self, cx: &mut Context<Self>) {
        self.password.update(cx, |input, cx| input.set_text("", cx));
    }

    fn on_input(
        &mut self,
        _: &Entity<TextInput>,
        event: &InputEvent,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            InputEvent::Confirm => self.submit(cx),
            InputEvent::Cancel => self.cancel(cx),
            InputEvent::Changed => {
                if self.error.take().is_some() {
                    cx.notify();
                }
            }
        }
    }

    /// Cancels authentication, clears secrets, and emits [`TgAuthEvent::Cancelled`].
    pub fn cancel(&mut self, cx: &mut Context<Self>) {
        self.qr_poll_task = None;
        self.clear_password(cx);
        cx.emit(TgAuthEvent::Cancelled);
        cx.notify();
    }

    /// Switches between Phone and QR Code login tabs.
    pub fn select_tab(&mut self, tab: TgAuthTab, cx: &mut Context<Self>) {
        if self.busy || self.tab == tab {
            return;
        }
        self.qr_poll_task = None;
        self.tab = tab;
        self.error = None;
        match tab {
            TgAuthTab::Phone => {
                self.qr_matrix = None;
                if matches!(self.state, TgAuthState::WaitQrCode { .. }) {
                    self.state = TgAuthState::WaitPhoneNumber;
                }
                cx.notify();
            }
            TgAuthTab::QrCode => {
                self.request_qr(cx);
            }
        }
    }

    /// Returns from OTP or 2FA step back to phone number entry.
    pub fn back_to_phone(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.qr_poll_task = None;
        self.clear_password(cx);
        self.code.update(cx, |input, cx| input.set_text("", cx));
        self.tab = TgAuthTab::Phone;
        self.state = TgAuthState::WaitPhoneNumber;
        self.qr_matrix = None;
        self.error = None;
        cx.notify();
    }

    /// Reloads the authentication state from the backend (used on initial load and offline retry).
    pub fn refresh_state(&mut self, cx: &mut Context<Self>) {
        self.qr_poll_task = None;
        self.run_bridge(cx, "tg-auth-state", TgAuthBridge::auth_state);
    }

    /// Downloads/verifies the TDLib runtime library and re-checks the authentication state.
    pub fn setup_engine(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.qr_poll_task = None;
        self.state = TgAuthState::SettingUpEngine;
        self.run_bridge(cx, "tg-auth-setup-engine", TgAuthBridge::setup_library);
    }

    /// Wipes the local Telegram session/cache and opens a fresh phone/QR sign-in form.
    pub fn reset_and_sign_in(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.qr_poll_task = None;
        self.clear_password(cx);
        self.run_bridge(cx, "tg-auth-reset", |bridge| {
            bridge.log_out_and_wipe()?;
            Ok(TgAuthState::WaitPhoneNumber)
        });
    }

    /// Requests a fresh QR login URI from the backend.
    pub fn request_qr(&mut self, cx: &mut Context<Self>) {
        self.qr_poll_task = None;
        self.tab = TgAuthTab::QrCode;
        self.run_bridge(cx, "tg-auth-qr", TgAuthBridge::request_qr_code);
    }

    /// Polls the backend for QR code scan confirmation.
    pub fn poll_qr(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.qr_poll_task = None;
        self.run_bridge(cx, "tg-auth-qr-poll", TgAuthBridge::poll_qr_status);
    }

    /// Schedules an automatic background poll while displaying a QR login code so scanning on a
    /// mobile device completes sign-in automatically.
    fn schedule_qr_poll(&mut self, cx: &mut Context<Self>) {
        self.qr_poll_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(QR_AUTO_POLL_INTERVAL).await;
            let _ = this.update(cx, |this, cx| {
                if matches!(this.state, TgAuthState::WaitQrCode { .. }) && !this.busy {
                    this.poll_qr(cx);
                }
            });
        }));
    }

    /// Submits the active form step (Phone -> OTP -> 2FA, or retries from Offline).
    pub fn submit(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        match &self.state {
            TgAuthState::WaitPhoneNumber => {
                let phone = self.phone.read(cx).committed_text().trim().to_owned();
                if phone.is_empty() {
                    self.error = Some(t!("tg_auth.phone_required").into_owned().into());
                    cx.notify();
                    return;
                }
                self.run_bridge(cx, "tg-auth-phone", move |bridge| {
                    bridge.submit_phone(&phone)
                });
            }
            TgAuthState::WaitCode { .. } => {
                let code = self.code.read(cx).committed_text().trim().to_owned();
                if code.is_empty() {
                    self.error = Some(t!("tg_auth.code_required").into_owned().into());
                    cx.notify();
                    return;
                }
                self.run_bridge(cx, "tg-auth-code", move |bridge| bridge.submit_code(&code));
            }
            TgAuthState::WaitPassword { .. } => {
                let password = self.password.read(cx).text().to_owned();
                if password.is_empty() {
                    self.error = Some(t!("tg_auth.password_required").into_owned().into());
                    cx.notify();
                    return;
                }
                // Clear the password from the UI input immediately after handing it off.
                self.clear_password(cx);
                self.run_bridge(cx, "tg-auth-2fa", move |bridge| {
                    bridge.submit_password(&password)
                });
            }
            TgAuthState::WaitQrCode { .. } => self.poll_qr(cx),
            TgAuthState::LibraryMissing { .. } => self.setup_engine(cx),
            TgAuthState::Offline { .. } => self.refresh_state(cx),
            TgAuthState::Loading | TgAuthState::SettingUpEngine | TgAuthState::Ready { .. } => {}
        }
    }

    fn run_bridge(
        &mut self,
        cx: &mut Context<Self>,
        thread_name: &'static str,
        call: impl FnOnce(&dyn TgAuthBridge) -> Result<TgAuthState, TgAuthError> + Send + 'static,
    ) {
        self.busy = true;
        self.error = None;
        cx.notify();

        let bridge = Arc::clone(&self.bridge);
        let (tx, rx) = flume::bounded(1);
        crate::explorer::spawn_thread(thread_name, move || {
            let _ = tx.send(call(bridge.as_ref()));
        });
        cx.spawn(async move |this, cx| {
            let result = rx
                .recv_async()
                .await
                .unwrap_or_else(|_| Err(TgAuthError::Backend(t!("tg_auth.failed").into_owned())));
            let _ = this.update(cx, |this, cx| {
                this.apply_result(result, cx);
            });
        })
        .detach();
    }

    fn apply_result(&mut self, result: Result<TgAuthState, TgAuthError>, cx: &mut Context<Self>) {
        self.busy = false;
        match result {
            Ok(next) => {
                self.error = None;
                self.qr_matrix = None;
                match &next {
                    TgAuthState::WaitQrCode { link } => {
                        self.tab = TgAuthTab::QrCode;
                        match QrMatrix::encode(link) {
                            Ok(matrix) => self.qr_matrix = Some(Arc::new(matrix)),
                            Err(_) => {
                                self.error = Some(t!("tg_auth.qr_error").into_owned().into());
                            }
                        }
                        self.state = next;
                        self.schedule_qr_poll(cx);
                        cx.notify();
                        return;
                    }
                    TgAuthState::WaitPhoneNumber
                    | TgAuthState::WaitCode { .. }
                    | TgAuthState::WaitPassword { .. } => {
                        self.tab = TgAuthTab::Phone;
                    }
                    TgAuthState::Ready { account_label } => {
                        let account_label = account_label.clone();
                        self.qr_poll_task = None;
                        self.state = next;
                        cx.emit(TgAuthEvent::Authenticated { account_label });
                        cx.notify();
                        return;
                    }
                    TgAuthState::Loading
                    | TgAuthState::SettingUpEngine
                    | TgAuthState::LibraryMissing { .. }
                    | TgAuthState::Offline { .. } => {}
                }
                self.state = next;
            }
            Err(TgAuthError::Offline(reason)) => {
                self.state = TgAuthState::Offline {
                    reason: (!reason.trim().is_empty()).then_some(reason),
                };
                self.error = None;
            }
            Err(err) => {
                // Keep the selected tab in sync with the underlying auth state when a tab-switch
                // backend call fails (e.g. `request_qr_code` errors while still on `WaitPhoneNumber`).
                self.tab = match self.state {
                    TgAuthState::WaitQrCode { .. } => TgAuthTab::QrCode,
                    _ => TgAuthTab::Phone,
                };
                self.error = Some(err.display_message().into());
            }
        }
        cx.notify();
    }

    fn render_tabs(&self, cx: &mut Context<Self>) -> AnyElement {
        let on_phone = self.tab == TgAuthTab::Phone;
        let on_qr = self.tab == TgAuthTab::QrCode;
        let make_tab = |id: &'static str, label: String, active: bool, target: TgAuthTab| {
            segment(
                div()
                    .id(id)
                    .a11y(gpui::Role::Tab, label.clone())
                    .aria_selected(active)
                    .flex_1()
                    .h(theme::h_ctl_md())
                    .px(theme::s_12())
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .text_size(theme::fs_13())
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.select_tab(target, cx);
                    }))
                    .child(label),
                active,
                theme::text_muted(),
            )
        };
        Segmented::new()
            .w_full()
            .child(make_tab(
                "tg-auth-tab-phone",
                t!("tg_auth.tab_phone").into_owned(),
                on_phone,
                TgAuthTab::Phone,
            ))
            .child(make_tab(
                "tg-auth-tab-qr",
                t!("tg_auth.tab_qr").into_owned(),
                on_qr,
                TgAuthTab::QrCode,
            ))
            .into_any_element()
    }

    fn render_qr_body(&self, cx: &mut Context<Self>) -> AnyElement {
        let qr_visual = match &self.qr_matrix {
            Some(matrix) => render_qr_canvas(Arc::clone(matrix)),
            None => div()
                .size(qr_box_size())
                .flex()
                .items_center()
                .justify_center()
                .rounded(theme::r_8())
                .bg(theme::wash())
                .text_size(theme::fs_12())
                .text_color(theme::text_muted())
                .child(t!("tg_auth.loading").into_owned())
                .into_any_element(),
        };
        div()
            .flex()
            .flex_col()
            .items_center()
            .gap(theme::s_12())
            .child(qr_visual)
            .child(
                div()
                    .text_size(theme::fs_12())
                    .text_color(theme::text_muted())
                    .child(t!("tg_auth.qr_instructions").into_owned()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(theme::s_8())
                    .child(
                        Button::new("tg-auth-qr-refresh", t!("tg_auth.qr_refresh").into_owned())
                            .variant(ButtonVariant::Standard)
                            .size(ButtonSize::Small)
                            .disabled(self.busy)
                            .key_stop()
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.request_qr(cx);
                            })),
                    )
                    .child(
                        Button::new("tg-auth-qr-check", t!("tg_auth.qr_check").into_owned())
                            .variant(ButtonVariant::Primary)
                            .size(ButtonSize::Small)
                            .disabled(self.busy)
                            .key_stop()
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.poll_qr(cx);
                            })),
                    ),
            )
            .into_any_element()
    }

    fn render_engine_missing_body(reason: Option<&str>) -> AnyElement {
        div()
            .p(theme::s_12())
            .rounded(theme::r_8())
            .bg(theme::wash())
            .border_1()
            .border_color(theme::line())
            .flex()
            .flex_col()
            .gap(theme::s_6())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(theme::s_8())
                    .font_weight(theme::FW_STRONG)
                    .child(
                        svg()
                            .path(Icon::Info.path())
                            .size(theme::icon())
                            .text_color(theme::text_muted()),
                    )
                    .child(t!("tg_auth.engine_missing_title").into_owned()),
            )
            .child(
                div()
                    .text_size(theme::fs_12())
                    .text_color(theme::text_muted())
                    .child(t!("tg_auth.engine_missing_desc").into_owned()),
            )
            .children(reason.filter(|r| !r.trim().is_empty()).map(|detail| {
                div()
                    .text_size(theme::fs_11())
                    .text_color(theme::text_subtle())
                    .child(detail.to_owned())
            }))
            .into_any_element()
    }

    fn render_offline_body(reason: Option<&str>, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex()
            .flex_col()
            .gap(theme::s_8())
            .child(
                div()
                    .p(theme::s_12())
                    .rounded(theme::r_8())
                    .bg(theme::wash())
                    .border_1()
                    .border_color(theme::line())
                    .flex()
                    .flex_col()
                    .gap(theme::s_6())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(theme::s_8())
                            .font_weight(theme::FW_STRONG)
                            .child(
                                svg()
                                    .path(Icon::Info.path())
                                    .size(theme::icon())
                                    .text_color(theme::text_muted()),
                            )
                            .child(t!("tg_auth.offline_title").into_owned()),
                    )
                    .child(
                        div()
                            .text_size(theme::fs_12())
                            .text_color(theme::text_muted())
                            .child(
                                reason.map_or_else(
                                    || t!("tg_auth.offline_desc").into_owned(),
                                    str::to_owned,
                                ),
                            ),
                    ),
            )
            .child(
                Link::new(
                    "tg-auth-reset-session",
                    t!("tg_auth.reset_sign_in").into_owned(),
                )
                .key_stop()
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.reset_and_sign_in(cx);
                })),
            )
            .into_any_element()
    }

    fn render_back_link(cx: &mut Context<Self>) -> AnyElement {
        Link::new(
            "tg-auth-back-phone",
            t!("tg_auth.back_to_phone").into_owned(),
        )
        .key_stop()
        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
            this.back_to_phone(cx);
        }))
        .into_any_element()
    }

    fn render_step_body(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        match &self.state {
            TgAuthState::Loading => div()
                .py(theme::s_24())
                .flex()
                .items_center()
                .justify_center()
                .text_size(theme::fs_13())
                .text_color(theme::text_muted())
                .child(t!("tg_auth.loading").into_owned())
                .into_any_element(),
            TgAuthState::SettingUpEngine => div()
                .py(theme::s_24())
                .flex()
                .items_center()
                .justify_center()
                .text_size(theme::fs_13())
                .text_color(theme::text_muted())
                .child(t!("tg_auth.setting_up_engine").into_owned())
                .into_any_element(),
            TgAuthState::LibraryMissing { reason } => {
                Self::render_engine_missing_body(reason.as_deref())
            }
            TgAuthState::Offline { reason } => Self::render_offline_body(reason.as_deref(), cx),
            TgAuthState::WaitPhoneNumber => div()
                .flex()
                .flex_col()
                .gap(theme::s_12())
                .child(self.render_tabs(cx))
                .child(labeled_field(
                    t!("tg_auth.phone_label").into_owned(),
                    field(&self.phone, window, cx),
                ))
                .into_any_element(),
            TgAuthState::WaitQrCode { .. } => div()
                .flex()
                .flex_col()
                .gap(theme::s_12())
                .child(self.render_tabs(cx))
                .child(self.render_qr_body(cx))
                .into_any_element(),
            TgAuthState::WaitCode { destination } => div()
                .flex()
                .flex_col()
                .gap(theme::s_12())
                .child(
                    div()
                        .text_size(theme::fs_13())
                        .text_color(theme::text_muted())
                        .child(t!("tg_auth.code_intro", destination = destination).into_owned()),
                )
                .child(labeled_field(
                    t!("tg_auth.code_label").into_owned(),
                    field(&self.code, window, cx),
                ))
                .child(Self::render_back_link(cx))
                .into_any_element(),
            TgAuthState::WaitPassword { hint } => div()
                .flex()
                .flex_col()
                .gap(theme::s_12())
                .child(labeled_field(
                    t!("tg_auth.password_label").into_owned(),
                    field(&self.password, window, cx),
                ))
                .children(hint.as_ref().map(|h| {
                    div()
                        .text_size(theme::fs_12())
                        .text_color(theme::text_subtle())
                        .child(t!("tg_auth.password_hint", hint = h).into_owned())
                }))
                .child(Self::render_back_link(cx))
                .into_any_element(),
            TgAuthState::Ready { account_label } => div()
                .p(theme::s_12())
                .rounded(theme::r_8())
                .bg(theme::wash())
                .text_size(theme::fs_13())
                .text_color(theme::text())
                .child(t!("tg_auth.ready_title", account = account_label).into_owned())
                .into_any_element(),
        }
    }

    fn render_footer(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let cancel_btn = Button::new("tg-auth-cancel", t!("tg_auth.cancel_btn").into_owned())
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.cancel(cx);
            }));

        match &self.state {
            TgAuthState::WaitPhoneNumber => Some(
                DialogButtons::new(
                    cancel_btn,
                    Button::new("tg-auth-submit", t!("tg_auth.continue_btn").into_owned())
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.submit(cx);
                        })),
                )
                .into_any_element(),
            ),
            TgAuthState::WaitCode { .. } => Some(
                DialogButtons::new(
                    cancel_btn,
                    Button::new("tg-auth-submit", t!("tg_auth.verify_btn").into_owned())
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.submit(cx);
                        })),
                )
                .into_any_element(),
            ),
            TgAuthState::WaitPassword { .. } => Some(
                DialogButtons::new(
                    cancel_btn,
                    Button::new("tg-auth-submit", t!("tg_auth.sign_in_btn").into_owned())
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.submit(cx);
                        })),
                )
                .into_any_element(),
            ),
            TgAuthState::LibraryMissing { .. } => Some(
                DialogButtons::new(
                    cancel_btn,
                    Button::new(
                        "tg-auth-download-engine",
                        t!("tg_auth.download_engine_btn").into_owned(),
                    )
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.setup_engine(cx);
                    })),
                )
                .into_any_element(),
            ),
            TgAuthState::Offline { .. } => {
                let secondary = if self.bridge.has_offline_cache() {
                    Button::new(
                        "tg-auth-offline-browse",
                        t!("tg_auth.browse_offline_btn").into_owned(),
                    )
                    .on_click(cx.listener(|_, _: &ClickEvent, _, cx| {
                        cx.emit(TgAuthEvent::ContinueOffline);
                    }))
                } else {
                    cancel_btn
                };
                Some(
                    DialogButtons::new(
                        secondary,
                        Button::new("tg-auth-retry", t!("tg_auth.retry_btn").into_owned())
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.refresh_state(cx);
                            })),
                    )
                    .into_any_element(),
                )
            }
            TgAuthState::WaitQrCode { .. }
            | TgAuthState::Loading
            | TgAuthState::SettingUpEngine => Some(
                div()
                    .pt(theme::s_8())
                    .flex()
                    .justify_end()
                    .child(
                        cancel_btn
                            .variant(ButtonVariant::Standard)
                            .size(ButtonSize::Regular)
                            .key_stop(),
                    )
                    .into_any_element(),
            ),
            TgAuthState::Ready { .. } => None,
        }
    }
}

impl Render for TgAuthView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("tg-auth-view")
            .key_context(AUTH_CONTEXT)
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &TgAuthCancel, _, cx| {
                this.cancel(cx);
            }))
            .w(auth_panel_w())
            .max_w_full()
            .p(theme::dialog_pad())
            .rounded(theme::r_12())
            .bg(theme::overlay())
            .shadow(theme::elev_3())
            .ui_font()
            .text_size(theme::fs_14())
            .text_color(theme::text())
            .flex()
            .flex_col()
            .gap(theme::dialog_gap())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(theme::s_4())
                    .child(theme::type_window_title(div()).child(t!("tg_auth.title").into_owned()))
                    .child(
                        div()
                            .text_size(theme::fs_12())
                            .text_color(theme::text_muted())
                            .child(t!("tg_auth.subtitle").into_owned()),
                    ),
            )
            .children(self.notice.as_ref().map(|msg| {
                div()
                    .p(theme::s_8())
                    .rounded(theme::r_8())
                    .bg(theme::wash())
                    .border_1()
                    .border_color(theme::line())
                    .text_size(theme::fs_12())
                    .text_color(theme::text_muted())
                    .child(msg.clone())
            }))
            .child(self.render_step_body(window, cx))
            .children(self.error.as_ref().map(|msg| error_line(msg.clone())))
            .children(self.render_footer(cx))
    }
}

/// Renders a [`QrMatrix`] natively in GPUI using a single `canvas` with a 4-module quiet zone
/// and semantic theme tokens (`theme::paper()` background, `theme::text()` dark modules).
fn render_qr_canvas(matrix: Arc<QrMatrix>) -> AnyElement {
    div()
        .id("tg-auth-qr-canvas")
        .a11y(gpui::Role::Image, t!("tg_auth.tab_qr"))
        .size(qr_box_size())
        .rounded(theme::r_8())
        .border_1()
        .border_color(theme::line())
        .overflow_hidden()
        .child(
            canvas(
                |_, _, _| {},
                move |bounds: Bounds<Pixels>, (), window, _| {
                    let quiet: usize = 4;
                    let total = matrix.size() + quiet * 2;
                    if total == 0 {
                        return;
                    }
                    let side = f32::from(bounds.size.width).min(f32::from(bounds.size.height));
                    let cell = (side / total as f32).floor().max(1.);
                    let drawn = cell * total as f32;
                    let ox = f32::from(bounds.origin.x)
                        + ((f32::from(bounds.size.width) - drawn) / 2.).floor();
                    let oy = f32::from(bounds.origin.y)
                        + ((f32::from(bounds.size.height) - drawn) / 2.).floor();

                    // Light quiet-zone background.
                    window.paint_quad(gpui::fill(bounds, theme::paper()));

                    let fg = theme::text();
                    for r in 0..matrix.size() {
                        for c in 0..matrix.size() {
                            if matrix.get(r, c) {
                                let rect = Bounds::new(
                                    point(
                                        px(ox + (c + quiet) as f32 * cell),
                                        px(oy + (r + quiet) as f32 * cell),
                                    ),
                                    size(px(cell), px(cell)),
                                );
                                window.paint_quad(gpui::fill(rect, fg));
                            }
                        }
                    }
                },
            )
            .size_full(),
        )
        .into_any_element()
}

fn labeled_field(label_text: String, input: gpui::Div) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .gap(theme::s_4())
        .child(crate::net_dialog::label(label_text))
        .child(input)
}

/// Events emitted by [`TgLogoutDialog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TgLogoutEvent {
    /// Logout and local account data wipe succeeded.
    LoggedOut,
    /// User cancelled and closed the dialog without logging out.
    Closed,
}

/// Confirmation dialog for signing out of ARC Drive.
///
/// Queries the durable `Upload Queue` pending count via [`TgAuthBridge::pending_upload_count`] and
/// renders a prominent danger warning when uploads are still queued before wiping local account
/// data (`Metadata Cache`, `Content Cache`, `Upload Queue`, and TDLib session).
pub struct TgLogoutDialog {
    bridge: Arc<dyn TgAuthBridge>,
    focus: FocusHandle,
    pending_uploads: usize,
    /// Checking the SQLite `Upload Queue` off the UI thread before allowing confirm.
    checking_queue: bool,
    busy: bool,
    error: Option<SharedString>,
}

impl EventEmitter<TgLogoutEvent> for TgLogoutDialog {}

impl Focusable for TgLogoutDialog {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl TgLogoutDialog {
    /// Opens a logout confirmation dialog and queries `bridge.pending_upload_count()` on a
    /// background thread so SQLite I/O never blocks the UI thread.
    pub fn new(bridge: Arc<dyn TgAuthBridge>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let mut this = Self {
            bridge,
            focus,
            pending_uploads: 0,
            checking_queue: true,
            busy: false,
            error: None,
        };
        this.refresh_pending_uploads(cx);
        this
    }

    fn refresh_pending_uploads(&mut self, cx: &mut Context<Self>) {
        self.checking_queue = true;
        let bridge = Arc::clone(&self.bridge);
        let (tx, rx) = flume::bounded(1);
        crate::explorer::spawn_thread("tg-logout-check", move || {
            let _ = tx.send(bridge.pending_upload_count());
        });
        cx.spawn(async move |this, cx| {
            let result = rx
                .recv_async()
                .await
                .unwrap_or_else(|_| Err(TgAuthError::Backend(t!("tg_auth.failed").into_owned())));
            let _ = this.update(cx, |this, cx| {
                this.checking_queue = false;
                match result {
                    Ok(count) => this.pending_uploads = count,
                    Err(err) => this.error = Some(err.display_message().into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Number of pending items currently in the `Upload Queue`.
    pub const fn pending_uploads(&self) -> usize {
        self.pending_uploads
    }

    /// Whether the dialog is still checking the `Upload Queue` count or wiping local data.
    pub const fn is_busy(&self) -> bool {
        self.checking_queue || self.busy
    }

    /// Current error message, if checking the queue or wiping failed.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Cancels logout without touching local account data.
    pub fn cancel(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        cx.emit(TgLogoutEvent::Closed);
    }

    /// Confirms logout: invokes [`TgAuthBridge::log_out_and_wipe`] on a background thread.
    pub fn confirm(&mut self, cx: &mut Context<Self>) {
        if self.checking_queue || self.busy {
            return;
        }
        self.busy = true;
        self.error = None;
        cx.notify();

        let bridge = Arc::clone(&self.bridge);
        let (tx, rx) = flume::bounded(1);
        crate::explorer::spawn_thread("tg-logout", move || {
            let _ = tx.send(bridge.log_out_and_wipe());
        });
        cx.spawn(async move |this, cx| {
            let result = rx
                .recv_async()
                .await
                .unwrap_or_else(|_| Err(TgAuthError::Backend(t!("tg_auth.failed").into_owned())));
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match result {
                    Ok(()) => cx.emit(TgLogoutEvent::LoggedOut),
                    Err(err) => this.error = Some(err.display_message().into()),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for TgLogoutDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pending_banner = (self.pending_uploads > 0).then(|| {
            let warning_text =
                tn!("tg_auth.logout_pending_warning", self.pending_uploads).into_owned();
            div()
                .id("tg-logout-pending-warning")
                .a11y_live(gpui::Role::Alert, warning_text.clone())
                .p(theme::s_12())
                .rounded(theme::r_8())
                .bg(theme::danger_surface())
                .border_1()
                .border_color(theme::danger())
                .flex()
                .flex_col()
                .gap(theme::s_4())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(theme::s_6())
                        .font_weight(theme::FW_STRONG)
                        .text_color(theme::danger())
                        .child(
                            svg()
                                .path(Icon::Info.path())
                                .flex_none()
                                .size(theme::icon())
                                .text_color(theme::danger()),
                        )
                        .child(t!("tg_auth.logout_pending_title").into_owned()),
                )
                .child(
                    div()
                        .text_size(theme::fs_12())
                        .text_color(theme::text())
                        .child(warning_text),
                )
        });

        let ok_label = if self.busy {
            t!("tg_auth.logout_busy").into_owned()
        } else {
            t!("tg_auth.logout_confirm_btn").into_owned()
        };

        Dialog::new("tg-logout-dialog", t!("tg_auth.logout_title").into_owned())
            .alert(true)
            .width(DialogWidth::Message)
            .message(t!("tg_auth.logout_message").into_owned())
            .focus_scope(&self.focus)
            .key_context(LOGOUT_CONTEXT)
            .on_action(cx.listener(|this, _: &TgLogoutCancel, _, cx| {
                this.cancel(cx);
            }))
            .on_dismiss(cx.listener(|this, _, _, cx| {
                this.cancel(cx);
            }))
            .children(pending_banner)
            .children(self.error.as_ref().map(|msg| error_line(msg.clone())))
            .buttons(
                DialogButtons::new(
                    Button::new("tg-logout-cancel", t!("tg_auth.cancel_btn").into_owned())
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.cancel(cx);
                        })),
                    Button::new("tg-logout-confirm", ok_label)
                        .disabled(self.checking_queue || self.busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.confirm(cx);
                        })),
                )
                .danger(true),
            )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use gpui::{TestAppContext, VisualTestContext};
    use parking_lot::Mutex;

    use super::*;

    struct FakeBridge {
        state: Mutex<TgAuthState>,
        qr_link: Mutex<String>,
        qr_confirmed: AtomicBool,
        fail_next: Mutex<Option<TgAuthError>>,
        pending_uploads: AtomicUsize,
        wiped: AtomicBool,
        submitted_phones: Mutex<Vec<String>>,
        submitted_codes: Mutex<Vec<String>>,
        submitted_passwords: Mutex<Vec<String>>,
    }

    impl FakeBridge {
        fn new(initial: TgAuthState) -> Self {
            Self {
                state: Mutex::new(initial),
                qr_link: Mutex::new(
                    "tg://login?token=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".into(),
                ),
                qr_confirmed: AtomicBool::new(false),
                fail_next: Mutex::new(None),
                pending_uploads: AtomicUsize::new(0),
                wiped: AtomicBool::new(false),
                submitted_phones: Mutex::new(Vec::new()),
                submitted_codes: Mutex::new(Vec::new()),
                submitted_passwords: Mutex::new(Vec::new()),
            }
        }

        fn with_pending(self, count: usize) -> Self {
            self.pending_uploads.store(count, Ordering::Relaxed);
            self
        }

        fn fail_once(&self, err: TgAuthError) {
            *self.fail_next.lock() = Some(err);
        }

        fn take_failure(&self) -> Option<TgAuthError> {
            self.fail_next.lock().take()
        }
    }

    impl TgAuthBridge for FakeBridge {
        fn auth_state(&self) -> Result<TgAuthState, TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            Ok(self.state.lock().clone())
        }

        fn submit_phone(&self, phone: &str) -> Result<TgAuthState, TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            self.submitted_phones.lock().push(phone.to_owned());
            let next = TgAuthState::WaitCode {
                destination: phone.to_owned(),
            };
            *self.state.lock() = next.clone();
            Ok(next)
        }

        fn request_qr_code(&self) -> Result<TgAuthState, TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            let next = TgAuthState::WaitQrCode {
                link: self.qr_link.lock().clone(),
            };
            *self.state.lock() = next.clone();
            Ok(next)
        }

        fn poll_qr_status(&self) -> Result<TgAuthState, TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            if self.qr_confirmed.load(Ordering::Relaxed) {
                let next = TgAuthState::Ready {
                    account_label: "@arcdrive_qr".into(),
                };
                *self.state.lock() = next.clone();
                Ok(next)
            } else {
                Ok(self.state.lock().clone())
            }
        }

        fn submit_code(&self, code: &str) -> Result<TgAuthState, TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            self.submitted_codes.lock().push(code.to_owned());
            let next = TgAuthState::WaitPassword {
                hint: Some("pet name".into()),
            };
            *self.state.lock() = next.clone();
            Ok(next)
        }

        fn submit_password(&self, password: &str) -> Result<TgAuthState, TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            self.submitted_passwords.lock().push(password.to_owned());
            let next = TgAuthState::Ready {
                account_label: "+15550100199".into(),
            };
            *self.state.lock() = next.clone();
            Ok(next)
        }

        fn pending_upload_count(&self) -> Result<usize, TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            Ok(self.pending_uploads.load(Ordering::Relaxed))
        }

        fn log_out_and_wipe(&self) -> Result<(), TgAuthError> {
            if let Some(err) = self.take_failure() {
                return Err(err);
            }
            self.wiped.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    fn wait_idle(cx: &mut VisualTestContext, busy: impl Fn(&mut VisualTestContext) -> bool) {
        for _ in 0..100 {
            cx.run_until_parked();
            if !busy(cx) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("timed out waiting for async tg_auth step");
    }

    #[gpui::test]
    fn phone_otp_and_2fa_flow_authenticates_and_clears_password(cx: &mut TestAppContext) {
        let bridge = Arc::new(FakeBridge::new(TgAuthState::WaitPhoneNumber));
        let events: Arc<Mutex<Vec<TgAuthEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_sub = Arc::clone(&events);

        let (view, cx) = cx.add_window_view({
            let bridge: Arc<dyn TgAuthBridge> = Arc::clone(&bridge) as Arc<dyn TgAuthBridge>;
            move |window, cx| TgAuthView::new(bridge, TgAuthState::WaitPhoneNumber, window, cx)
        });
        cx.update(|_, cx| {
            cx.subscribe(&view, move |_, event: &TgAuthEvent, _| {
                events_sub.lock().push(event.clone());
            })
            .detach();
        });

        // Empty phone shows validation error without hitting backend.
        view.update(cx, TgAuthView::submit);
        cx.run_until_parked();
        assert!(view.read_with(cx, |v, _| v.error().is_some()));
        assert!(bridge.submitted_phones.lock().is_empty());

        // Step 1: Submit phone -> WaitCode.
        let phone_input = view.read_with(cx, |v, _| v.phone_input().clone());
        phone_input.update(cx, |i, cx| i.set_text("+15550100199", cx));
        view.update(cx, TgAuthView::submit);
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(
            view.read_with(cx, |v, _| v.state().clone()),
            TgAuthState::WaitCode {
                destination: "+15550100199".into()
            }
        );

        // Step 2: Invalid OTP shows error and stays on WaitCode.
        bridge.fail_once(TgAuthError::InvalidInput("Wrong code".into()));
        let code_input = view.read_with(cx, |v, _| v.code_input().clone());
        code_input.update(cx, |i, cx| i.set_text("00000", cx));
        view.update(cx, TgAuthView::submit);
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(
            view.read_with(cx, |v, _| v.error().map(str::to_owned)),
            Some("Wrong code".into())
        );

        // Step 2 retry: Valid OTP -> WaitPassword.
        code_input.update(cx, |i, cx| i.set_text("54321", cx));
        view.update(cx, TgAuthView::submit);
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(
            view.read_with(cx, |v, _| v.state().clone()),
            TgAuthState::WaitPassword {
                hint: Some("pet name".into())
            }
        );

        // Step 3: 2FA password -> Ready, input cleared immediately.
        let pass_input = view.read_with(cx, |v, _| v.password_input().clone());
        pass_input.update(cx, |i, cx| i.set_text("s3cr3t!", cx));
        view.update(cx, TgAuthView::submit);
        assert!(
            pass_input.read_with(cx, |i, _| i.text().is_empty()),
            "password input must be cleared on submit"
        );
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(
            view.read_with(cx, |v, _| v.state().clone()),
            TgAuthState::Ready {
                account_label: "+15550100199".into()
            }
        );
        assert_eq!(
            *events.lock(),
            vec![TgAuthEvent::Authenticated {
                account_label: "+15550100199".into()
            }]
        );
        assert_eq!(*bridge.submitted_passwords.lock(), vec!["s3cr3t!"]);
    }

    #[gpui::test]
    fn qr_code_tab_generates_matrix_and_polls_to_ready(cx: &mut TestAppContext) {
        let bridge = Arc::new(FakeBridge::new(TgAuthState::WaitPhoneNumber));
        let (view, cx) = cx.add_window_view({
            let bridge: Arc<dyn TgAuthBridge> = Arc::clone(&bridge) as Arc<dyn TgAuthBridge>;
            move |window, cx| TgAuthView::new(bridge, TgAuthState::WaitPhoneNumber, window, cx)
        });

        view.update(cx, |v, cx| v.select_tab(TgAuthTab::QrCode, cx));
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(view.read_with(cx, |v, _| v.tab()), TgAuthTab::QrCode);
        assert!(
            view.read_with(cx, |v, _| v.qr_matrix().is_some()),
            "QR matrix must be generated for tg://login URI"
        );
        // Trigger a render pass to ensure the GPUI QR canvas paints cleanly.
        cx.update(|window, _| window.refresh());
        cx.run_until_parked();

        // Confirm scan on another device and poll.
        bridge.qr_confirmed.store(true, Ordering::Relaxed);
        view.update(cx, TgAuthView::poll_qr);
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(
            view.read_with(cx, |v, _| v.state().clone()),
            TgAuthState::Ready {
                account_label: "@arcdrive_qr".into()
            }
        );
    }

    #[gpui::test]
    fn offline_error_switches_to_offline_state_and_recovers_on_retry(cx: &mut TestAppContext) {
        let bridge = Arc::new(FakeBridge::new(TgAuthState::WaitPhoneNumber));
        bridge.fail_once(TgAuthError::Offline("No internet connection".into()));

        let (view, cx) = cx.add_window_view({
            let bridge: Arc<dyn TgAuthBridge> = Arc::clone(&bridge) as Arc<dyn TgAuthBridge>;
            move |window, cx| TgAuthView::new(bridge, TgAuthState::Loading, window, cx)
        });
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(
            view.read_with(cx, |v, _| v.state().clone()),
            TgAuthState::Offline {
                reason: Some("No internet connection".into())
            }
        );

        // Retrying succeeds and moves to WaitPhoneNumber.
        view.update(cx, TgAuthView::submit);
        wait_idle(cx, |cx| view.read_with(cx, |v, _| v.is_busy()));
        assert_eq!(
            view.read_with(cx, |v, _| v.state().clone()),
            TgAuthState::WaitPhoneNumber
        );
    }

    #[gpui::test]
    fn logout_dialog_checks_pending_upload_queue_and_wipes_on_confirm(cx: &mut TestAppContext) {
        let bridge = Arc::new(
            FakeBridge::new(TgAuthState::Ready {
                account_label: "@tester".into(),
            })
            .with_pending(3),
        );
        let events: Arc<Mutex<Vec<TgLogoutEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_sub = Arc::clone(&events);

        let (dialog, cx) = cx.add_window_view({
            let bridge: Arc<dyn TgAuthBridge> = Arc::clone(&bridge) as Arc<dyn TgAuthBridge>;
            move |window, cx| TgLogoutDialog::new(bridge, window, cx)
        });
        cx.update(|_, cx| {
            cx.subscribe(&dialog, move |_, event: &TgLogoutEvent, _| {
                events_sub.lock().push(event.clone());
            })
            .detach();
        });

        wait_idle(cx, |cx| dialog.read_with(cx, |d, _| d.is_busy()));
        assert_eq!(dialog.read_with(cx, |d, _| d.pending_uploads()), 3);
        cx.update(|window, _| window.refresh());
        cx.run_until_parked();

        // Cancel must NOT wipe local account data.
        dialog.update(cx, TgLogoutDialog::cancel);
        cx.run_until_parked();
        assert!(!bridge.wiped.load(Ordering::Relaxed));
        assert_eq!(*events.lock(), vec![TgLogoutEvent::Closed]);

        // Confirm invokes log_out_and_wipe and emits LoggedOut.
        dialog.update(cx, TgLogoutDialog::confirm);
        wait_idle(cx, |cx| dialog.read_with(cx, |d, _| d.is_busy()));
        assert!(bridge.wiped.load(Ordering::Relaxed));
        assert_eq!(
            *events.lock(),
            vec![TgLogoutEvent::Closed, TgLogoutEvent::LoggedOut]
        );
    }
}
