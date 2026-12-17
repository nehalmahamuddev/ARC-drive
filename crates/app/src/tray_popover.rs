//! Centralized Google Drive-style System Tray Sync Popover and shared ARC Drive live status /
//! Error Log resolution UI synchronized between the tray popover and the main Arke window.

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arke_core::format::format_size;
use arke_syncd::proto::{
    ConnectionState, DaemonStatus, ErrorCategory, ErrorLogEntry, MassDeleteAlert,
    MassDeleteDecision, PausedRootInfo, RootPauseReason,
};
use gpui::{
    AnyElement, App, Bounds, ClickEvent, Context, FocusHandle, KeyDownEvent, Pixels, SharedString,
    Subscription, Window, WindowBackgroundAppearance, WindowBounds, WindowHandle, WindowKind,
    WindowOptions, div, point, prelude::*, px, size, svg,
};
use rust_i18n::t;

use crate::app_windows::{bring_to_front, last_window, open_explorer};
use crate::assets::Icon;
use crate::components::{Button, ButtonVariant};
use crate::explorer::Services;
use crate::open_request::note_open_by;
use crate::redraw::Stores;
use crate::tg_bridge::{TG_DRIVE_ROOT, TgRuntime};
use crate::theme::{self, UiFont as _};

const POPOVER_WIDTH: f32 = 380.;
const POPOVER_HEIGHT: f32 = 470.;
const TASKBAR_CLEARANCE: f32 = 56.;
const EDGE_MARGIN: f32 = 12.;
/// Window deactivation caused by clicking the Windows tray icon closes the popover on mouse-down
/// shortly before `WM_LBUTTONUP` fires `TogglePopover`; suppress reopening within this window.
const TRAY_REOPEN_DEBOUNCE: Duration = Duration::from_millis(250);

/// Cheaply cloned snapshot of live ARC Drive daemon + foreground upload telemetry shared by the
/// System Tray Popover and the main Arke window without per-frame `Vec` cloning.
#[derive(Clone, Debug, Default)]
pub(crate) struct LiveSyncSnapshot {
    pub(crate) daemon_connected: bool,
    pub(crate) status: Option<Arc<DaemonStatus>>,
    pub(crate) error_logs: Arc<[ErrorLogEntry]>,
    pub(crate) daemon_active_transfers: u64,
    pub(crate) active_transfers: u64,
    pub(crate) upload_bps: u64,
    pub(crate) download_bps: u64,
}

impl LiveSyncSnapshot {
    /// Reads the current synchronized ARC Drive state from `SyncDaemonStore` and `UploadTrayStore`.
    pub(crate) fn read(cx: &App) -> Option<Self> {
        let store = TgRuntime::syncd_store(cx)?;
        let syncd = store.read(cx);
        let status = syncd.status_arc();
        let error_logs = syncd.error_logs_arc();
        let fg_uploads = crate::upload_tray::UploadTrayStore::summary(cx);
        let daemon_connected = syncd.is_connected();

        let (daemon_active, daemon_up, daemon_down) = match status.as_deref() {
            Some(st) => (
                st.active_transfers.max(st.pending_uploads),
                st.upload_bytes_per_sec,
                st.download_bytes_per_sec,
            ),
            None => (0, 0, 0),
        };
        let active_transfers = daemon_active.saturating_add(fg_uploads.active_items as u64);
        let upload_bps = daemon_up.saturating_add(fg_uploads.speed_bps);

        Some(Self {
            daemon_connected,
            status,
            error_logs,
            daemon_active_transfers: daemon_active,
            active_transfers,
            upload_bps,
            download_bps: daemon_down,
        })
    }

    pub(crate) fn paused(&self) -> bool {
        self.status.as_deref().is_some_and(|st| st.paused)
    }

    pub(crate) fn connection(&self) -> &ConnectionState {
        self.status
            .as_deref()
            .map_or(&ConnectionState::Checking, |st| &st.connection)
    }

    pub(crate) fn mounted_drive(&self) -> Option<&str> {
        self.status
            .as_deref()
            .and_then(|st| st.mounted_drive.as_deref())
    }

    pub(crate) fn paused_roots(&self) -> &[PausedRootInfo] {
        self.status
            .as_deref()
            .map_or(&[], |st| st.paused_roots.as_slice())
    }

    pub(crate) fn pending_alerts(&self) -> &[MassDeleteAlert] {
        self.status
            .as_deref()
            .map_or(&[], |st| st.pending_alerts.as_slice())
    }

    /// Returns `true` when there are actionable errors, alerts, or paused roots needing attention.
    pub(crate) fn has_attention_items(&self) -> bool {
        !self.pending_alerts().is_empty()
            || !self.error_logs.is_empty()
            || !self.paused_roots().is_empty()
    }

    /// Returns `true` when the main Arke window's top-bar status pill should stay visible so
    /// Global Pause/Resume, live status, and Error Logs are always accessible from the main window.
    pub(crate) fn should_surface_in_top_bar(&self) -> bool {
        self.daemon_connected || self.has_attention_items()
    }
}

/// Formats a byte-per-second throughput rate (e.g. `1.5 MB/s` or `0 B/s`).
pub(crate) fn format_rate(bps: u64) -> String {
    format!("{}/s", format_size(bps))
}

/// Formats the Windows notification area hover tooltip from live [`DaemonStatus`].
pub(crate) fn format_tray_tooltip(status: &DaemonStatus) -> String {
    if status.paused {
        return t!("tray_sync.tooltip_paused").into_owned();
    }
    let count = status.active_transfers.max(status.pending_uploads);
    if count > 0 {
        return t!("tray_sync.tooltip_syncing", count = count).into_owned();
    }
    match status.connection {
        ConnectionState::Offline { .. } => t!("tray_sync.tooltip_offline").into_owned(),
        _ => t!("tray_sync.tooltip_up_to_date").into_owned(),
    }
}

/// Toggles the centralized System Tray Sync Popover window near `(anchor_x, anchor_y)` in logical
/// screen pixels, debouncing deactivation-then-click so clicking the tray icon closes it cleanly.
pub(crate) fn toggle(
    cx: &mut App,
    services: &Services,
    anchor_x: Option<i32>,
    anchor_y: Option<i32>,
    last_dismissed: Rc<Cell<Option<Instant>>>,
) -> Option<WindowHandle<TrayPopover>> {
    if let Some(existing) = cx
        .windows()
        .into_iter()
        .find_map(|w| w.downcast::<TrayPopover>())
    {
        last_dismissed.set(None);
        let _ = existing.update(cx, |_, window, _| window.remove_window());
        return None;
    }

    if let Some(dismissed_at) = last_dismissed.take()
        && dismissed_at.elapsed() < TRAY_REOPEN_DEBOUNCE
    {
        return None;
    }

    let (bounds, display_id) = popover_bounds(cx, anchor_x, anchor_y);
    let services = services.clone();
    let opened = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            display_id,
            kind: WindowKind::PopUp,
            titlebar: None,
            window_decorations: Some(crate::chrome::DECORATIONS),
            focus: true,
            show: true,
            is_movable: false,
            is_resizable: false,
            app_id: crate::app_windows::window_app_id(),
            window_background: WindowBackgroundAppearance::Transparent,
            ..Default::default()
        },
        move |window, cx| cx.new(|cx| TrayPopover::new(services, last_dismissed, window, cx)),
    );
    match opened {
        Ok(handle) => {
            cx.activate(true);
            Some(handle)
        }
        Err(err) => {
            log::warn!("cannot open ARC Drive tray popover: {err:#}");
            None
        }
    }
}

fn popover_bounds(
    cx: &App,
    anchor_x: Option<i32>,
    anchor_y: Option<i32>,
) -> (Bounds<Pixels>, Option<gpui::DisplayId>) {
    let w = theme::scaled_px(POPOVER_WIDTH);
    let h = theme::scaled_px(POPOVER_HEIGHT);
    let margin = theme::scaled_px(EDGE_MARGIN);
    let clearance = theme::scaled_px(TASKBAR_CLEARANCE);

    let displays = cx.displays();
    let chosen = displays
        .iter()
        .find(|d| {
            let b = d.bounds();
            anchor_x.zip(anchor_y).is_some_and(|(ax, ay)| {
                let x = px(ax as f32);
                let y = px(ay as f32);
                x >= b.origin.x
                    && x <= b.origin.x + b.size.width
                    && y >= b.origin.y
                    && y <= b.origin.y + b.size.height
            })
        })
        .or_else(|| {
            cx.primary_display()
                .as_ref()
                .and_then(|p| displays.iter().find(|d| d.id() == p.id()))
        })
        .or_else(|| displays.first());

    let Some(display) = chosen else {
        return (
            Bounds {
                origin: point(px(100.), px(100.)),
                size: size(w, h),
            },
            None,
        );
    };

    let area = display.visible_bounds();
    let origin = compute_anchored_origin(area, size(w, h), margin, clearance, anchor_x, anchor_y);
    (
        Bounds {
            origin,
            size: size(w, h),
        },
        Some(display.id()),
    )
}

fn compute_anchored_origin(
    area: Bounds<Pixels>,
    popup: gpui::Size<Pixels>,
    margin: Pixels,
    clearance: Pixels,
    anchor_x: Option<i32>,
    anchor_y: Option<i32>,
) -> gpui::Point<Pixels> {
    let min_x = area.origin.x + margin;
    let max_x = (area.origin.x + area.size.width - popup.width - margin).max(min_x);
    let min_y = area.origin.y + margin;
    let max_y = (area.origin.y + area.size.height - popup.height - margin).max(min_y);

    let desired_x = anchor_x.map_or(max_x, |ax| px(ax as f32) - popup.width / 2.);
    let desired_y = anchor_y.map_or_else(
        || (area.origin.y + area.size.height - popup.height - clearance).max(min_y),
        |ay| {
            let ay = px(ay as f32);
            if ay > area.origin.y + area.size.height / 2. {
                ay - popup.height - margin
            } else {
                ay + margin
            }
        },
    );

    point(desired_x.clamp(min_x, max_x), desired_y.clamp(min_y, max_y))
}

/// Minimal Google Drive-style System Tray Sync Popover backed by `arke-syncd` over IPC.
pub(crate) struct TrayPopover {
    services: Services,
    focus: FocusHandle,
    _watch: Vec<Subscription>,
}

impl TrayPopover {
    fn new(
        services: Services,
        last_dismissed: Rc<Cell<Option<Instant>>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut watch =
            crate::redraw::follow(Stores::SYNCD | Stores::UPLOADS | Stores::SETTINGS, cx);
        watch.push(cx.observe_window_activation(window, move |_, window, _| {
            if !window.is_window_active() {
                last_dismissed.set(Some(Instant::now()));
                window.remove_window();
            }
        }));
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        Self {
            services,
            focus,
            _watch: watch,
        }
    }
}

impl Render for TrayPopover {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        crate::redraw::drawing(cx.entity_id());
        let snapshot = LiveSyncSnapshot::read(cx).unwrap_or_default();
        let mounted = snapshot.mounted_drive().map(str::to_owned);
        let services = self.services.clone();

        let header = div()
            .flex_none()
            .px(theme::s_12())
            .pt(theme::s_12())
            .pb(theme::s_8())
            .flex()
            .items_center()
            .gap(theme::s_8())
            .child(
                svg()
                    .path(status_icon(&snapshot).path())
                    .size(theme::icon())
                    .text_color(status_tint(&snapshot)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_weight(theme::FW_STRONG)
                    .text_size(theme::fs_14())
                    .child(t!("tray_sync.title").into_owned()),
            )
            .child(
                Button::new(
                    "tray-sync-open-arke",
                    t!("tray_sync.open_arke").into_owned(),
                )
                .variant(ButtonVariant::Subtle)
                .on_click(move |_: &ClickEvent, window, cx| {
                    window.remove_window();
                    bring_or_open_arke(&services, cx);
                }),
            );

        let body = render_sync_popover_body(
            &snapshot,
            "tray",
            Some(build_open_arke_cb(&self.services, mounted.clone(), true)),
            mounted.map(|root| build_open_explorer_cb(&self.services, root, true)),
        );

        div()
            .id("arc-drive-tray-popover")
            .ui_font()
            .track_focus(&self.focus)
            .on_key_down(|ev: &KeyDownEvent, window, _| {
                if ev.keystroke.key == "escape" {
                    window.remove_window();
                }
            })
            .size_full()
            .flex()
            .flex_col()
            .rounded(theme::r_12())
            .bg(theme::overlay())
            .border_1()
            .border_color(theme::line())
            .text_size(theme::fs_14())
            .text_color(theme::text())
            .child(header)
            .child(
                div()
                    .flex_none()
                    .mx(theme::s_12())
                    .h(px(1.))
                    .bg(theme::line()),
            )
            .child(
                div()
                    .id("tray-popover-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(theme::s_12())
                    .flex()
                    .flex_col()
                    .gap(theme::s_12())
                    .child(body),
            )
    }
}

type DriveActionCallback = Arc<dyn Fn(&mut Window, &mut App) + 'static>;

fn build_open_arke_cb(
    services: &Services,
    mounted: Option<String>,
    close_window: bool,
) -> DriveActionCallback {
    let services = services.clone();
    Arc::new(move |window: &mut Window, cx: &mut App| {
        let target = mounted
            .clone()
            .map_or_else(|| PathBuf::from(TG_DRIVE_ROOT), PathBuf::from);
        if close_window {
            window.remove_window();
        }
        open_target_in_arke(&services, target, cx);
    })
}

fn build_open_explorer_cb(
    services: &Services,
    drive_root: String,
    close_window: bool,
) -> DriveActionCallback {
    let shell = Arc::clone(&services.shell);
    Arc::new(move |window: &mut Window, _cx: &mut App| {
        let shell = Arc::clone(&shell);
        let root = drive_root.clone();
        if close_window {
            window.remove_window();
        }
        crate::explorer::spawn_thread("tray-open-explorer", move || {
            if let Err(err) = shell.reveal_in_explorer(&PathBuf::from(&root), false) {
                log::warn!("failed to open mounted ARC Drive in Explorer: {err}");
            }
        });
    })
}

/// Renders the synchronized ARC Drive Live Status Tile, Global Pause/Resume, Open Mounted Drive,
/// and actionable categorized Error Logs inside the main Arke window's top-bar operations popover.
pub(crate) fn render_in_app_sync_section(
    snapshot: Option<&LiveSyncSnapshot>,
    services: &Services,
) -> Option<AnyElement> {
    let snapshot = snapshot?;
    if !snapshot.should_surface_in_top_bar() {
        return None;
    }
    let mounted = snapshot.mounted_drive().map(str::to_owned);
    let open_in_arke = build_open_arke_cb(services, mounted.clone(), false);
    let open_in_explorer = mounted.map(|root| build_open_explorer_cb(services, root, false));

    Some(
        div()
            .px(theme::s_8())
            .py(theme::s_6())
            .flex()
            .flex_col()
            .gap(theme::s_8())
            .child(render_sync_popover_body(
                snapshot,
                "ops",
                Some(open_in_arke),
                open_in_explorer,
            ))
            .into_any_element(),
    )
}

fn render_sync_popover_body(
    snapshot: &LiveSyncSnapshot,
    scope: &'static str,
    on_open_arke: Option<DriveActionCallback>,
    on_open_explorer: Option<DriveActionCallback>,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(theme::s_12())
        .child(render_live_status_tile(
            snapshot,
            scope,
            on_open_arke,
            on_open_explorer,
        ))
        .child(render_error_logs_section(snapshot, scope))
        .into_any_element()
}

fn render_live_status_tile(
    snapshot: &LiveSyncSnapshot,
    scope: &'static str,
    on_open_arke: Option<DriveActionCallback>,
    on_open_explorer: Option<DriveActionCallback>,
) -> AnyElement {
    let status_line = connection_status_label(snapshot);
    let transfer_line = if snapshot.active_transfers > 0 {
        let count = usize::try_from(snapshot.active_transfers).unwrap_or(usize::MAX);
        tn!("tray_sync.active_transfers", count).into_owned()
    } else {
        t!("tray_sync.up_to_date").into_owned()
    };
    let up_text = t!(
        "tray_sync.speed_up",
        rate = format_rate(snapshot.upload_bps)
    )
    .into_owned();
    let down_text = t!(
        "tray_sync.speed_down",
        rate = format_rate(snapshot.download_bps)
    )
    .into_owned();

    div()
        .p(theme::s_12())
        .rounded(theme::r_8())
        .bg(theme::card())
        .border_1()
        .border_color(theme::line())
        .flex()
        .flex_col()
        .gap(theme::s_8())
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_8())
                .child(
                    svg()
                        .path(status_icon(snapshot).path())
                        .size(theme::icon())
                        .text_color(status_tint(snapshot)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .truncate()
                                .font_weight(theme::FW_STRONG)
                                .text_size(theme::fs_13())
                                .child(status_line),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_size(theme::fs_12())
                                .text_color(theme::text_muted())
                                .child(transfer_line),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_12())
                .text_size(theme::fs_12())
                .text_color(theme::text_muted())
                .child(up_text)
                .child(down_text),
        )
        .child(render_status_actions(
            snapshot,
            scope,
            on_open_arke,
            on_open_explorer,
        ))
        .into_any_element()
}

fn render_status_actions(
    snapshot: &LiveSyncSnapshot,
    scope: &'static str,
    on_open_arke: Option<DriveActionCallback>,
    on_open_explorer: Option<DriveActionCallback>,
) -> AnyElement {
    let paused = snapshot.paused();
    let next_paused = !paused;
    let pause_label = if paused {
        t!("tray_sync.resume").into_owned()
    } else {
        t!("tray_sync.pause").into_owned()
    };
    let pause_btn = Button::new((scope, 1usize), pause_label)
        .variant(if paused {
            ButtonVariant::Primary
        } else {
            ButtonVariant::Standard
        })
        .disabled(!snapshot.daemon_connected)
        .on_click(move |_: &ClickEvent, _, cx| {
            TgRuntime::set_sync_paused(next_paused, cx);
        });

    let drive_label = snapshot.mounted_drive().map_or_else(
        || t!("tray_sync.open_drive", drive = t!("tray_sync.title")).into_owned(),
        |d| t!("tray_sync.open_drive", drive = d).into_owned(),
    );
    let open_drive_btn = on_open_arke.map(|cb| {
        Button::new((scope, 2usize), drive_label)
            .variant(ButtonVariant::Subtle)
            .on_click(move |_: &ClickEvent, window, cx| cb(window, cx))
    });
    let explorer_btn = on_open_explorer.map(|cb| {
        Button::new(
            (scope, 3usize),
            t!("tray_sync.open_in_explorer").into_owned(),
        )
        .variant(ButtonVariant::Subtle)
        .on_click(move |_: &ClickEvent, window, cx| cb(window, cx))
    });

    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(theme::s_6())
        .child(pause_btn)
        .children(open_drive_btn)
        .children(explorer_btn)
        .into_any_element()
}

fn render_error_logs_section(snapshot: &LiveSyncSnapshot, scope: &'static str) -> AnyElement {
    let alerts = snapshot.pending_alerts();
    let paused_roots = snapshot.paused_roots();
    let visible_logs: Vec<&ErrorLogEntry> = snapshot
        .error_logs
        .iter()
        .filter(|entry| {
            if entry.category != ErrorCategory::SafetyGuard {
                return true;
            }
            let covered_by_alert = alerts.iter().any(|a| a.message == entry.message);
            let covered_by_pause = paused_roots.iter().any(|p| p.message == entry.message);
            !covered_by_alert && !covered_by_pause
        })
        .collect();

    let has_logs = !visible_logs.is_empty();
    let has_any = !alerts.is_empty()
        || paused_roots
            .iter()
            .any(|p| !matches!(p.reason, RootPauseReason::MassDeletePending { .. }))
        || has_logs;

    let header = div()
        .flex()
        .items_center()
        .gap(theme::s_8())
        .child(
            div()
                .flex_1()
                .font_weight(theme::FW_STRONG)
                .text_size(theme::fs_13())
                .child(t!("tray_sync.errors_title").into_owned()),
        )
        .when(has_logs, |d| {
            d.child(
                Button::new((scope, 10usize), t!("tray_sync.clear_all").into_owned())
                    .variant(ButtonVariant::Subtle)
                    .on_click(|_: &ClickEvent, _, cx| {
                        TgRuntime::clear_error_log(None, cx);
                    }),
            )
        });

    let mut items: Vec<AnyElement> = Vec::new();
    for (ix, alert) in alerts.iter().enumerate() {
        items.push(render_mass_delete_alert_row(scope, ix, alert));
    }
    for paused in paused_roots {
        if matches!(paused.reason, RootPauseReason::MassDeletePending { .. }) {
            continue;
        }
        items.push(render_paused_root_row(paused));
    }
    for (ix, entry) in visible_logs.into_iter().enumerate() {
        items.push(render_error_log_row(scope, ix, entry));
    }

    div()
        .flex()
        .flex_col()
        .gap(theme::s_6())
        .child(header)
        .when(!has_any, |d| {
            d.child(
                div()
                    .text_size(theme::fs_12())
                    .text_color(theme::text_muted())
                    .child(t!("tray_sync.errors_empty").into_owned()),
            )
        })
        .children(items)
        .into_any_element()
}

fn render_mass_delete_alert_row(
    scope: &'static str,
    ix: usize,
    alert: &MassDeleteAlert,
) -> AnyElement {
    let alert_id = alert.id;
    let desc = if alert.sample_paths.is_empty() {
        alert.message.clone()
    } else {
        format!("{} ({})", alert.message, alert.sample_paths.join(", "))
    };
    let reject_btn = Button::new(
        (scope, 1_000 + ix * 2),
        t!("settings.arc_drive_guard_reject").into_owned(),
    )
    .variant(ButtonVariant::Primary)
    .on_click(move |_: &ClickEvent, _, cx| {
        TgRuntime::resolve_mass_delete(alert_id, MassDeleteDecision::RejectAndRestore, cx);
    });
    let approve_btn = Button::new(
        (scope, 1_000 + ix * 2 + 1),
        t!("settings.arc_drive_guard_approve").into_owned(),
    )
    .variant(ButtonVariant::Subtle)
    .on_click(move |_: &ClickEvent, _, cx| {
        TgRuntime::resolve_mass_delete(alert_id, MassDeleteDecision::Approve, cx);
    });

    div()
        .p(theme::s_8())
        .rounded(theme::r_8())
        .bg(theme::danger_surface())
        .border_1()
        .border_color(theme::danger())
        .flex()
        .flex_col()
        .gap(theme::s_6())
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_6())
                .child(
                    svg()
                        .path(Icon::Trash.path())
                        .size(theme::icon())
                        .text_color(theme::danger()),
                )
                .child(
                    div()
                        .font_weight(theme::FW_STRONG)
                        .text_size(theme::fs_12())
                        .text_color(theme::danger())
                        .child(t!("settings.arc_drive_guard_paused_title").into_owned()),
                ),
        )
        .child(
            div()
                .text_size(theme::fs_12())
                .text_color(theme::text_muted())
                .child(desc),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_6())
                .child(reject_btn)
                .child(approve_btn),
        )
        .into_any_element()
}

fn render_paused_root_row(paused: &PausedRootInfo) -> AnyElement {
    div()
        .p(theme::s_8())
        .rounded(theme::r_8())
        .bg(theme::card())
        .border_1()
        .border_color(theme::line())
        .flex()
        .flex_col()
        .gap(theme::s_4())
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_6())
                .child(
                    svg()
                        .path(Icon::Drive.path())
                        .size(theme::icon())
                        .text_color(theme::text_muted()),
                )
                .child(
                    div()
                        .font_weight(theme::FW_STRONG)
                        .text_size(theme::fs_12())
                        .child(t!("tray_sync.cat_guard").into_owned()),
                ),
        )
        .child(
            div()
                .text_size(theme::fs_12())
                .text_color(theme::text_muted())
                .child(paused.message.clone()),
        )
        .into_any_element()
}

fn render_error_log_row(scope: &'static str, ix: usize, entry: &ErrorLogEntry) -> AnyElement {
    let entry_id = entry.id;
    let (cat_label, icon) = match entry.category {
        ErrorCategory::SyncFailed => (t!("tray_sync.cat_network").into_owned(), Icon::CloudError),
        ErrorCategory::FileTooLarge => {
            (t!("tray_sync.cat_oversized").into_owned(), Icon::CloudError)
        }
        ErrorCategory::Conflict => (t!("tray_sync.cat_conflict").into_owned(), Icon::Refresh),
        ErrorCategory::MountFailed => (t!("tray_sync.cat_mount").into_owned(), Icon::Drive),
        ErrorCategory::SafetyGuard => (t!("tray_sync.cat_guard").into_owned(), Icon::Trash),
    };

    let primary_action = match entry.category {
        ErrorCategory::SyncFailed | ErrorCategory::MountFailed => Some(
            Button::new((scope, 2_000 + ix * 2), t!("tray_sync.retry").into_owned())
                .variant(ButtonVariant::Standard)
                .on_click(move |_: &ClickEvent, _, cx| {
                    TgRuntime::retry_error_log(entry_id, cx);
                }),
        ),
        ErrorCategory::Conflict => Some(
            Button::new(
                (scope, 2_000 + ix * 2),
                t!("tray_sync.keep_both").into_owned(),
            )
            .variant(ButtonVariant::Standard)
            .on_click(move |_: &ClickEvent, _, cx| {
                TgRuntime::retry_error_log(entry_id, cx);
            }),
        ),
        ErrorCategory::FileTooLarge | ErrorCategory::SafetyGuard => None,
    };

    let dismiss_btn = Button::new(
        (scope, 2_000 + ix * 2 + 1),
        t!("tray_sync.dismiss").into_owned(),
    )
    .variant(ButtonVariant::Subtle)
    .on_click(move |_: &ClickEvent, _, cx| {
        TgRuntime::clear_error_log(Some(entry_id), cx);
    });

    div()
        .p(theme::s_8())
        .rounded(theme::r_8())
        .bg(theme::card())
        .border_1()
        .border_color(theme::line())
        .flex()
        .flex_col()
        .gap(theme::s_4())
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_6())
                .child(
                    svg()
                        .path(icon.path())
                        .size(theme::icon())
                        .text_color(theme::danger()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_weight(theme::FW_STRONG)
                        .text_size(theme::fs_12())
                        .child(SharedString::from(cat_label)),
                ),
        )
        .children(entry.path.as_ref().map(|path| {
            div()
                .truncate()
                .text_size(theme::fs_12())
                .child(path.clone())
        }))
        .child(
            div()
                .text_size(theme::fs_12())
                .text_color(theme::text_muted())
                .child(entry.message.clone()),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_6())
                .children(primary_action)
                .child(dismiss_btn),
        )
        .into_any_element()
}

fn connection_status_label(snapshot: &LiveSyncSnapshot) -> String {
    if !snapshot.daemon_connected {
        return t!("tray_sync.status_disconnected").into_owned();
    }
    if snapshot.paused() {
        return t!("tray_sync.status_paused").into_owned();
    }
    match snapshot.connection() {
        ConnectionState::Connected { account_label } => {
            t!("tray_sync.status_connected", account = account_label).into_owned()
        }
        ConnectionState::Offline { .. } => t!("tray_sync.status_offline").into_owned(),
        ConnectionState::Checking => t!("tray_sync.status_checking").into_owned(),
        ConnectionState::SignedOut { .. } => t!("tray_sync.status_signed_out").into_owned(),
        ConnectionState::Error { reason } => reason.clone(),
    }
}

fn status_icon(snapshot: &LiveSyncSnapshot) -> Icon {
    if !snapshot.daemon_connected || snapshot.has_attention_items() {
        Icon::CloudError
    } else if snapshot.paused() {
        Icon::Pause
    } else if snapshot.active_transfers > 0 {
        Icon::CloudSyncing
    } else {
        Icon::Cloud
    }
}

fn status_tint(snapshot: &LiveSyncSnapshot) -> gpui::Rgba {
    if snapshot.has_attention_items() {
        theme::danger()
    } else if snapshot.paused() || !snapshot.daemon_connected {
        theme::text_muted()
    } else {
        theme::signal()
    }
}

fn bring_or_open_arke(services: &Services, cx: &mut App) {
    if let Some(window) = last_window(cx) {
        let _ = window.update(cx, |_, window, _| bring_to_front(window, None));
        cx.activate(true);
    } else {
        note_open_by("tray popover", "open Arke clicked");
        if open_explorer(cx, services, None, None, Instant::now()) {
            cx.activate(true);
        }
    }
}

fn open_target_in_arke(services: &Services, target: PathBuf, cx: &mut App) {
    note_open_by("tray popover", "open mounted ARC Drive clicked");
    if open_explorer(cx, services, Some(target), None, Instant::now()) {
        cx.activate(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_real_time_transfer_rates_and_clamps_popover_origin_inside_work_area() {
        assert_eq!(format_rate(0), "0 B/s");
        assert!(format_rate(2_097_152).ends_with("/s"));

        let area = Bounds {
            origin: point(px(0.), px(0.)),
            size: size(px(1920.), px(1040.)),
        };
        let popup = size(px(380.), px(470.));

        let origin = compute_anchored_origin(area, popup, px(12.), px(56.), Some(1860), Some(1060));
        assert!(origin.x >= px(12.));
        assert!(origin.x + popup.width <= px(1908.));
        assert!(origin.y >= px(12.));
        assert!(origin.y + popup.height <= px(1028.));

        let top_left = compute_anchored_origin(area, popup, px(12.), px(56.), Some(5), Some(5));
        assert_eq!(top_left.x, px(12.));
        assert_eq!(top_left.y, px(17.));
    }

    #[test]
    fn tooltip_reflects_paused_syncing_offline_and_up_to_date_states() {
        let mut status = DaemonStatus {
            connection: ConnectionState::Connected {
                account_label: "@user".to_owned(),
            },
            ..DaemonStatus::default()
        };
        assert_eq!(
            format_tray_tooltip(&status),
            t!("tray_sync.tooltip_up_to_date").into_owned()
        );

        status.active_transfers = 3;
        assert_eq!(
            format_tray_tooltip(&status),
            t!("tray_sync.tooltip_syncing", count = 3).into_owned()
        );

        status.paused = true;
        assert_eq!(
            format_tray_tooltip(&status),
            t!("tray_sync.tooltip_paused").into_owned()
        );

        status.paused = false;
        status.active_transfers = 0;
        status.connection = ConnectionState::Offline {
            has_cached_session: true,
        };
        assert_eq!(
            format_tray_tooltip(&status),
            t!("tray_sync.tooltip_offline").into_owned()
        );
    }
}
