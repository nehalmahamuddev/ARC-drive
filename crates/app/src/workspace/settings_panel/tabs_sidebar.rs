//! Settings › Tabs and windows › Tabs, and Sidebar and Home: where the tabs go and what opening
//! and closing them does, and how the sidebar behaves. Which of its sections show, and in what
//! order, is arranged in the sidebar itself (`layout.rs`, R-10). The Recycle Bin among the
//! favorites is also changed from the sidebar's own menus (#308); this is a second place for the
//! same setting. Home follows the sidebar: it hides the favorites and the network when the
//! sidebar does (#539, #584).

use std::borrow::Cow;
use std::path::PathBuf;

use gpui::{
    AnyElement, App, ClickEvent, Context, Entity, Focusable as _, SharedString, Window, div,
    prelude::*,
};
use rust_i18n::t;

use super::rows::{card, choice, command_field, row, row_desc, set, sub_row_with, switch};
use super::{Page, SettingsPanel};
use crate::assets::Icon;
use crate::settings::{
    ARC_DRIVE_CACHE_PRESETS_GB, ARC_DRIVE_LETTER_OPTIONS, LastTabAction, NewTabAction,
    SettingsStore, TabLayout,
};
use crate::text_input::{InputEvent, TextInput};
use crate::theme;

/// Side or top.
pub(super) fn tab_layout_options() -> [(TabLayout, Cow<'static, str>); 2] {
    [
        (TabLayout::Vertical, t!("settings.tabs_side")),
        (TabLayout::Horizontal, t!("settings.tabs_top")),
    ]
}

pub(super) fn tab_layout(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::TabsSide,
        t!("settings.tabs"),
        None,
        choice(
            "tabs",
            &tab_layout_options(),
            p.s.tab_layout,
            |st, v| st.tab_layout = v,
            p.ui,
        ),
    )
}

pub(super) fn one_tab_per_folder(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::TabOpen,
        t!("settings.one_tab_per_folder"),
        None,
        switch("one-tab-per-folder", p.s.one_tab_per_folder, |st| {
            st.one_tab_per_folder = !st.one_tab_per_folder;
        }),
    )
}

/// What Ctrl+T does (#90).
pub(super) fn new_tab_options() -> [(NewTabAction, Cow<'static, str>); 3] {
    [
        (NewTabAction::GoToFolder, t!("settings.new_tab_box")),
        (NewTabAction::Home, t!("settings.new_tab_home")),
        (NewTabAction::CurrentFolder, t!("settings.new_tab_here")),
    ]
}

pub(super) fn new_tab(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::TabNew,
        t!("settings.new_tab"),
        None,
        choice(
            "new-tab",
            &new_tab_options(),
            p.s.new_tab,
            |st, v| st.new_tab = v,
            p.ui,
        ),
    )
}

/// What closing the last tab does (#253, #255).
pub(super) fn last_tab_options() -> [(LastTabAction, Cow<'static, str>); 2] {
    [
        (LastTabAction::CloseWindow, t!("settings.last_tab_close")),
        (LastTabAction::Home, t!("settings.last_tab_home")),
    ]
}

pub(super) fn last_tab(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::Close,
        t!("settings.last_tab"),
        None,
        choice(
            "last-tab",
            &last_tab_options(),
            p.s.last_tab,
            |st, v| st.last_tab = v,
            p.ui,
        ),
    )
}

/// Also on the right-click menu of the collapsed sidebar; off by default.
pub(super) fn sidebar_peek(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::Sidebar,
        t!("settings.sidebar_peek"),
        None,
        switch("sidebar-peek", p.s.sidebar_peek, |st| {
            st.sidebar_peek = !st.sidebar_peek;
        }),
    )
}

pub(super) fn sidebar_follow(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::Subfolders,
        t!("settings.sidebar_follow"),
        None,
        switch("sidebar-follow", p.s.sidebar_follow, |st| {
            st.sidebar_follow = !st.sidebar_follow;
        }),
    )
}

/// The files recently used, on Home (#710 #1021); Windows' own "show recently used files" still
/// turns the list off for every program.
pub(super) fn home_recent_files(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::History,
        t!("settings.home_recent_files"),
        None,
        switch("home-recent-files", p.s.home_recent_files, |st| {
            st.home_recent_files = !st.home_recent_files;
        }),
    )
}

/// Show local disks, Windows quick-access folders, and local drives in Home and the sidebar.
/// Off by default in ARC Drive v1; turning it on restores local browsing.
pub(super) fn enable_local_drives(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::Drive,
        t!("settings.enable_local_drives"),
        Some(t!("settings.enable_local_drives_desc")),
        switch("enable-local-drives", p.s.enable_local_drives, |st| {
            st.enable_local_drives = !st.enable_local_drives;
        }),
    )
}

/// Formats an ARC Drive `Content Cache` budget preset using the localized GiB template.
pub(super) fn format_cache_budget_gb(gb: u64) -> Cow<'static, str> {
    t!("settings.arc_drive_cache_gb_value", n = gb)
}

/// Maximum local disk budget for the ARC Drive `Content Cache` (default 10 GiB).
pub(super) fn arc_drive_cache_max_gb(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::Drive,
        t!("settings.arc_drive_cache_max_gb"),
        Some(t!("settings.arc_drive_cache_max_gb_desc")),
        choice(
            "arc-drive-cache-max-gb",
            &ARC_DRIVE_CACHE_PRESETS_GB.map(|gb| (gb, format_cache_budget_gb(gb))),
            p.s.arc_drive_cache_max_gb,
            |st, gb: u64| st.arc_drive_cache_max_gb = gb,
            p.ui,
        ),
    )
}

/// Formats an ARC Drive virtual drive letter choice (`Auto` or `A:\`..`Z:\`).
pub(super) fn format_drive_letter(letter: Option<char>) -> Cow<'static, str> {
    match letter {
        Some(ch) => Cow::Owned(format!("{ch}:\\")),
        None => t!("settings.arc_drive_letter_auto"),
    }
}

/// Preferred Windows drive letter for the mounted ARC Drive virtual volume (`Auto` by default).
pub(super) fn arc_drive_letter(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::Drive,
        t!("settings.arc_drive_letter"),
        Some(t!("settings.arc_drive_letter_desc")),
        choice(
            "arc-drive-letter",
            &ARC_DRIVE_LETTER_OPTIONS.map(|opt| (opt, format_drive_letter(opt))),
            p.s.arc_drive_letter_normalized(),
            |st, letter: Option<char>| st.arc_drive_letter = letter,
            p.ui,
        ),
    )
}

/// Selective local folders connected for two-way sync to `Computers/<PC-Name>/<Folder>` or a
/// custom ARC Drive remote path.
pub(super) fn arc_drive_sync_folders(p: &Page<'_>, cx: &mut Context<SettingsPanel>) -> AnyElement {
    let pc_name = arke_syncd::writeback::default_pc_name();
    let local_focused = p
        .panel
        .sync_local_input
        .focus_handle(cx)
        .is_focused(p.window);
    let remote_focused = p
        .panel
        .sync_remote_input
        .focus_handle(cx)
        .is_focused(p.window);
    let add_button = crate::components::Button::new(
        "arc-drive-sync-add",
        t!("settings.arc_drive_sync_add").into_owned(),
    )
    .in_row()
    .key_stop()
    .into_div()
    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
        this.commit_sync_folder_inputs(window, cx);
    }));

    let mut rows: Vec<AnyElement> = vec![card(
        Icon::Folder,
        t!("settings.arc_drive_sync_folders"),
        Some(t!("settings.arc_drive_sync_folders_desc")),
        div()
            .flex()
            .items_center()
            .gap(theme::s_8())
            .child(command_field((&p.panel.sync_local_input, local_focused)))
            .child(command_field((&p.panel.sync_remote_input, remote_focused)))
            .child(add_button)
            .into_any_element(),
    )];

    let smart_synced_keys: std::collections::HashSet<String> =
        crate::tg_bridge::TgRuntime::syncd_store(cx)
            .and_then(|store| store.read(cx).status().cloned())
            .map(|st| {
                st.smart_synced_folders
                    .iter()
                    .map(|path| arke_syncd::ignore::normalize_local_path_key(path))
                    .collect()
            })
            .unwrap_or_default();

    if p.s.arc_drive_sync_folders.is_empty() {
        rows.push(sub_row_with(
            t!("settings.arc_drive_sync_empty"),
            None,
            div().into_any_element(),
        ));
    } else {
        for (ix, folder) in p.s.arc_drive_sync_folders.iter().enumerate() {
            let key = arke_syncd::ignore::normalize_local_path_key(
                &folder.local_path.display().to_string(),
            );
            let is_smart = folder.smart_synced || smart_synced_keys.contains(&key);
            rows.push(sync_folder_row(ix, folder, is_smart, &pc_name, cx));
        }
    }

    rows.extend(arc_drive_guard_rows(cx));

    div().flex().flex_col().children(rows).into_any_element()
}

fn sync_folder_row(
    ix: usize,
    folder: &crate::settings::ArcDriveSyncFolder,
    is_smart: bool,
    pc_name: &str,
    cx: &mut Context<SettingsPanel>,
) -> AnyElement {
    let local_for_toggle = folder.local_path.clone();
    let local_for_remove = folder.local_path.clone();
    let local_display = folder.local_path.display().to_string();
    let resolved_remote = arke_syncd::ignore::resolve_remote_folder_path(
        &folder.local_path,
        folder.remote_path.as_deref(),
        pc_name,
    )
    .unwrap_or_else(|_| {
        arke_syncd::ignore::default_remote_folder_path(&folder.local_path, pc_name)
    });
    let desc_text = if is_smart {
        format!(
            "{resolved_remote} · {}",
            t!("settings.arc_drive_smart_synced_badge")
        )
    } else {
        resolved_remote
    };
    let local_for_free = local_display.clone();
    let free_btn = crate::components::Button::new(
        ("arc-drive-sync-free", ix),
        t!("settings.arc_drive_free_up_space").into_owned(),
    )
    .in_row()
    .key_stop()
    .into_div()
    .on_click(move |_: &ClickEvent, _, cx: &mut App| {
        crate::tg_bridge::TgRuntime::free_up_space(local_for_free.clone(), cx);
    });
    let local_for_pin = local_display.clone();
    let pin_btn = crate::components::Button::new(
        ("arc-drive-sync-pin", ix),
        t!("settings.arc_drive_pin_to_device").into_owned(),
    )
    .in_row()
    .key_stop()
    .into_div()
    .on_click(move |_: &ClickEvent, _, cx: &mut App| {
        crate::tg_bridge::TgRuntime::pin_to_device(local_for_pin.clone(), cx);
    });
    let local_for_edit = local_display.clone();
    let remote_for_edit = folder.remote_path.clone().unwrap_or_default();
    let edit_btn = crate::components::Button::new(
        ("arc-drive-sync-edit", ix),
        t!("settings.arc_drive_sync_edit").into_owned(),
    )
    .in_row()
    .key_stop()
    .into_div()
    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
        this.sync_local_input
            .update(cx, |input, cx| input.set_text(local_for_edit.clone(), cx));
        this.sync_remote_input
            .update(cx, |input, cx| input.set_text(remote_for_edit.clone(), cx));
        let handle = this.sync_remote_input.focus_handle(cx);
        window.focus(&handle, cx);
    }));
    let remove_btn = crate::components::Button::new(
        ("arc-drive-sync-remove", ix),
        t!("settings.arc_drive_sync_remove").into_owned(),
    )
    .in_row()
    .key_stop()
    .into_div()
    .on_click(move |_: &ClickEvent, _, cx: &mut App| {
        let target = local_for_remove.clone();
        set(cx, move |st| st.remove_arc_drive_sync_folder(&target));
    });
    let toggle = crate::components::Switch::new(("arc-drive-sync-toggle", ix), folder.enabled)
        .key_stop()
        .on_toggle(move |_, _, cx| {
            let target = local_for_toggle.clone();
            set(cx, move |st| st.toggle_arc_drive_sync_folder(&target));
        })
        .into_any_element();
    row(
        Icon::Folder,
        SharedString::from(local_display),
        Some(row_desc(Cow::Owned(desc_text))),
        div()
            .flex()
            .items_center()
            .gap(theme::s_8())
            .child(toggle)
            .child(free_btn)
            .child(pin_btn)
            .child(edit_btn)
            .child(remove_btn)
            .into_any_element(),
    )
}

/// Live safety-guard alerts (mass-delete confirmation prompts with Approve / Reject & restore)
/// and paused-root banners (WinFsp unmount / external drive disconnect) from `arke-syncd`.
fn arc_drive_guard_rows(cx: &App) -> Vec<AnyElement> {
    let Some(status) = crate::tg_bridge::TgRuntime::syncd_store(cx)
        .and_then(|store| store.read(cx).status().cloned())
    else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (ix, alert) in status.pending_alerts.iter().enumerate() {
        let alert_id = alert.id;
        let desc_text = if alert.sample_paths.is_empty() {
            alert.message.clone()
        } else {
            format!("{} ({})", alert.message, alert.sample_paths.join(", "))
        };
        let reject_btn = guard_decision_button(
            ("arc-drive-guard-reject", ix),
            t!("settings.arc_drive_guard_reject").into_owned(),
            alert_id,
            arke_syncd::proto::MassDeleteDecision::RejectAndRestore,
        );
        let approve_btn = guard_decision_button(
            ("arc-drive-guard-approve", ix),
            t!("settings.arc_drive_guard_approve").into_owned(),
            alert_id,
            arke_syncd::proto::MassDeleteDecision::Approve,
        );
        rows.push(row(
            Icon::Trash,
            SharedString::from(t!("settings.arc_drive_guard_paused_title").into_owned()),
            Some(row_desc(Cow::Owned(desc_text))),
            div()
                .flex()
                .items_center()
                .gap(theme::s_8())
                .child(reject_btn)
                .child(approve_btn)
                .into_any_element(),
        ));
    }

    for paused in &status.paused_roots {
        if matches!(
            paused.reason,
            arke_syncd::proto::RootPauseReason::MassDeletePending { .. }
        ) {
            continue;
        }
        rows.push(row(
            Icon::Drive,
            SharedString::from(t!("settings.arc_drive_guard_paused_title").into_owned()),
            Some(row_desc(Cow::Owned(paused.message.clone()))),
            div().into_any_element(),
        ));
    }

    if let Some(last_err) = status.last_error.as_deref().filter(|s| !s.is_empty()) {
        let already_shown = status.pending_alerts.iter().any(|a| a.message == last_err)
            || status.paused_roots.iter().any(|p| p.message == last_err);
        if !already_shown {
            rows.push(row(
                Icon::Cloud,
                SharedString::from(t!("settings.arc_drive_sync_notice").into_owned()),
                Some(row_desc(Cow::Owned(last_err.to_owned()))),
                div().into_any_element(),
            ));
        }
    }
    rows
}

fn guard_decision_button(
    id: (&'static str, usize),
    label: String,
    alert_id: u64,
    decision: arke_syncd::proto::MassDeleteDecision,
) -> gpui::Stateful<gpui::Div> {
    crate::components::Button::new(id, label)
        .in_row()
        .key_stop()
        .into_div()
        .on_click(move |_: &ClickEvent, _, cx: &mut App| {
            crate::tg_bridge::TgRuntime::resolve_mass_delete(alert_id, decision, cx);
        })
}

/// User-defined Settings exclusion patterns merged with built-in ignore rules and `.arkeignore`.
pub(super) fn arc_drive_ignore_patterns(
    p: &Page<'_>,
    cx: &mut Context<SettingsPanel>,
) -> AnyElement {
    let focused = p
        .panel
        .sync_ignore_input
        .focus_handle(cx)
        .is_focused(p.window);
    let add_button = crate::components::Button::new(
        "arc-drive-ignore-add",
        t!("settings.arc_drive_ignore_add").into_owned(),
    )
    .in_row()
    .key_stop()
    .into_div()
    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
        this.commit_sync_ignore_input(window, cx);
    }));

    let mut rows: Vec<AnyElement> = vec![card(
        Icon::Subfolders,
        t!("settings.arc_drive_ignore_patterns"),
        Some(t!("settings.arc_drive_ignore_patterns_desc")),
        div()
            .flex()
            .items_center()
            .gap(theme::s_8())
            .child(command_field((&p.panel.sync_ignore_input, focused)))
            .child(add_button)
            .into_any_element(),
    )];

    for (ix, pattern) in p.s.arc_drive_ignore_patterns.iter().enumerate() {
        let target = pattern.clone();
        let remove_btn = crate::components::Button::new(
            ("arc-drive-ignore-remove", ix),
            t!("settings.arc_drive_sync_remove").into_owned(),
        )
        .in_row()
        .key_stop()
        .into_div()
        .on_click(move |_: &ClickEvent, _, cx: &mut App| {
            let pat = target.clone();
            set(cx, move |st| st.remove_arc_drive_ignore_pattern(&pat));
        });
        rows.push(sub_row_with(
            Cow::Owned(pattern.clone()),
            None,
            remove_btn.into_any_element(),
        ));
    }

    div().flex().flex_col().children(rows).into_any_element()
}

impl SettingsPanel {
    pub(super) fn on_sync_folder_input(
        &mut self,
        _: &Entity<TextInput>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            InputEvent::Changed => {}
            InputEvent::Confirm => self.commit_sync_folder_inputs(window, cx),
            InputEvent::Cancel => window.focus(&self.focus, cx),
        }
    }

    pub(super) fn commit_sync_folder_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let local_raw = self.sync_local_input.read(cx).committed_text();
        let local_trimmed = local_raw.trim().trim_matches('"').trim().to_owned();
        if local_trimmed.is_empty() {
            return;
        }
        let remote_raw = self.sync_remote_input.read(cx).committed_text();
        let remote_opt = {
            let r = remote_raw.trim();
            (!r.is_empty()).then(|| r.to_owned())
        };
        let pc_name = arke_syncd::writeback::default_pc_name();
        let local_path = PathBuf::from(local_trimmed);
        let mut added = false;
        SettingsStore::global(cx).update(cx, |store, cx| {
            store.update(
                |st| {
                    added = st.add_arc_drive_sync_folder(
                        local_path.clone(),
                        remote_opt.clone(),
                        &pc_name,
                    );
                },
                cx,
            );
        });
        if added {
            self.sync_local_input
                .update(cx, |input, cx| input.set_text("", cx));
            self.sync_remote_input
                .update(cx, |input, cx| input.set_text("", cx));
            window.focus(&self.focus, cx);
        }
    }

    pub(super) fn on_sync_ignore_input(
        &mut self,
        _: &Entity<TextInput>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            InputEvent::Changed => {}
            InputEvent::Confirm => self.commit_sync_ignore_input(window, cx),
            InputEvent::Cancel => window.focus(&self.focus, cx),
        }
    }

    pub(super) fn commit_sync_ignore_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.sync_ignore_input.read(cx).committed_text();
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            return;
        }
        let mut added = false;
        SettingsStore::global(cx).update(cx, |store, cx| {
            store.update(
                |st| {
                    added = st.add_arc_drive_ignore_pattern(&trimmed);
                },
                cx,
            );
        });
        if added {
            self.sync_ignore_input
                .update(cx, |input, cx| input.set_text("", cx));
            window.focus(&self.focus, cx);
        }
    }
}

/// The Recycle Bin at the end of the favorites; its page's pin button and the sidebar's menus
/// change it too (#308).
pub(super) fn recycle_pinned(p: &Page<'_>, _: &mut Context<SettingsPanel>) -> AnyElement {
    card(
        Icon::Trash,
        t!("settings.recycle_pinned"),
        None,
        switch("recycle-pinned", p.s.recycle_pinned, |st| {
            st.recycle_pinned = !st.recycle_pinned;
        }),
    )
}
