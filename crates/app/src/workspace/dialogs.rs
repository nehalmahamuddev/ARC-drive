//! The dialogs the window opens over its tabs: Arke's own network sign-in and connect dialog, and
//! the password of an archive being extracted (#346), asked for one archive after another when
//! several want one (#407).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::{AppContext as _, Context, Entity, Subscription, Window};

use super::Workspace;
use super::events::reopen_path_after_sign_in;
use crate::archive_password::{ArchivePasswordDialog, ArchivePasswordEvent, PasswordAsk};
use crate::explorer::Explorer;
use crate::motion::Leaving;
use crate::net_dialog::{NetDialog, NetDialogEvent, NetDialogKind};
use crate::settings::SettingsStore;
use crate::tg_auth::{TgAuthEvent, TgAuthState, TgAuthView, TgLogoutDialog, TgLogoutEvent};
use crate::tg_bridge::{TG_DRIVE_ROOT, TgRuntime, TgSessionStatus};

/// The window's dialogs: the network dialog and the archive password dialog while they are open,
/// and the archives waiting for theirs. Only this module opens and closes them; the window draws
/// them through [`Dialogs::net`] and [`Dialogs::archive_password`].
#[derive(Default)]
pub(super) struct Dialogs {
    /// Network login/connect dialog.
    net: Option<NetDialogSlot>,
    /// An archive's password, asked when extracting it (#346).
    archive_password: Option<ArchivePasswordSlot>,
    /// Further archives asking for their password while that dialog is open (several extracted
    /// at once, #407): asked one after another.
    password_waiting: Vec<(Entity<Explorer>, PasswordAsk)>,
    /// A cancelled network dialog fading out (it draws itself leaving).
    net_closing: Option<Leaving<Entity<NetDialog>>>,
    /// A cancelled archive password dialog fading out.
    password_closing: Option<Leaving<Entity<ArchivePasswordDialog>>>,
    /// ARC Drive Telegram authentication view (Phone OTP / 2FA / QR / Offline).
    tg_auth: Option<TgAuthSlot>,
    /// ARC Drive Telegram logout confirmation dialog.
    tg_logout: Option<TgLogoutSlot>,
}

impl Dialogs {
    /// The network dialog to draw: the open one, or a cancelled one fading out.
    pub(super) fn net(&self) -> Option<Entity<NetDialog>> {
        self.net.as_ref().map_or_else(
            || self.net_closing.as_ref().map(|ghost| ghost.value.clone()),
            |slot| Some(slot.dialog.clone()),
        )
    }

    /// The archive password dialog to draw: the open one, or a cancelled one fading out.
    pub(super) fn archive_password(&self) -> Option<Entity<ArchivePasswordDialog>> {
        self.archive_password.as_ref().map_or_else(
            || {
                self.password_closing
                    .as_ref()
                    .map(|ghost| ghost.value.clone())
            },
            |slot| Some(slot.dialog.clone()),
        )
    }

    /// The ARC Drive Telegram sign-in panel to draw, if open.
    pub(super) fn tg_auth(&self) -> Option<Entity<TgAuthView>> {
        self.tg_auth.as_ref().map(|slot| slot.view.clone())
    }

    /// The ARC Drive logout confirmation dialog to draw, if open.
    pub(super) fn tg_logout(&self) -> Option<Entity<TgLogoutDialog>> {
        self.tg_logout.as_ref().map(|slot| slot.dialog.clone())
    }
}

/// Open Telegram authentication panel, plus an optional pane/path to reopen after login.
struct TgAuthSlot {
    view: Entity<TgAuthView>,
    after: Option<(Entity<Explorer>, PathBuf)>,
    _events: Subscription,
}

/// Open Telegram logout confirmation dialog.
struct TgLogoutSlot {
    dialog: Entity<TgLogoutDialog>,
    _events: Subscription,
}

/// Open archive password dialog, and the pane and archive it extracts.
struct ArchivePasswordSlot {
    dialog: Entity<ArchivePasswordDialog>,
    view: Entity<Explorer>,
    archive: PathBuf,
    here: bool,
    _events: Subscription,
}

/// Open network dialog, plus the tab and path to reopen after a successful login.
struct NetDialogSlot {
    dialog: Entity<NetDialog>,
    after: Option<(Entity<Explorer>, PathBuf)>,
    _events: Subscription,
}

impl Workspace {
    /// Opens Arke's network login/connect dialog.
    pub(crate) fn open_net_dialog(
        &mut self,
        kind: NetDialogKind,
        after: Option<(Entity<Explorer>, PathBuf)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let shell = Arc::clone(&self.services.shell);
        let remotes = Arc::clone(&self.services.remotes);
        let dialog = cx.new(|cx| NetDialog::new(kind, shell, remotes, window, cx));
        let events = cx.subscribe_in(&dialog, window, Self::on_net_dialog);
        self.dialogs.net = Some(NetDialogSlot {
            dialog,
            after,
            _events: events,
        });
        cx.notify();
    }

    /// Asks for the password of the archive `view` is extracting; that pane then extracts with it.
    pub(super) fn ask_password(
        &mut self,
        view: &Entity<Explorer>,
        ask: &PasswordAsk,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (view, ask) = (view.clone(), ask.clone());
        if self.dialogs.archive_password.is_some() {
            self.dialogs.password_waiting.push((view, ask));
            return;
        }
        let name = ask.archive.file_name().map_or_else(
            || ask.archive.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let wrong = ask.wrong;
        let dialog = cx.new(|cx| ArchivePasswordDialog::new(name, wrong, window, cx));
        let events = cx.subscribe_in(&dialog, window, Self::on_archive_password);
        self.dialogs.archive_password = Some(ArchivePasswordSlot {
            dialog,
            view,
            archive: ask.archive,
            here: ask.here,
            _events: events,
        });
        cx.notify();
    }

    fn on_archive_password(
        &mut self,
        _: &Entity<ArchivePasswordDialog>,
        event: &ArchivePasswordEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(slot) = self.dialogs.archive_password.take() else {
            return;
        };
        self.focus_active(window, cx);
        match event {
            ArchivePasswordEvent::Submit(password) => {
                let password = password.clone();
                slot.view.update(cx, |v, cx| {
                    v.extract_archive(slot.archive, slot.here, Some(password), cx);
                });
            }
            ArchivePasswordEvent::Closed => {
                Leaving::start(
                    self,
                    slot.dialog,
                    |this| &mut this.dialogs.password_closing,
                    cx,
                );
            }
        }
        if !self.dialogs.password_waiting.is_empty() {
            let (view, ask) = self.dialogs.password_waiting.remove(0);
            self.ask_password(&view, &ask, window, cx);
        }
        cx.notify();
    }

    /// Asks for the password of `archive` as the active pane's extraction would.
    #[cfg(test)]
    pub(crate) fn ask_password_for_test(
        &mut self,
        archive: std::path::PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let view = self.active_view().clone();
        let ask = PasswordAsk {
            archive,
            here: false,
            wrong: false,
        };
        self.ask_password(&view, &ask, window, cx);
    }

    #[cfg(test)]
    pub(crate) fn archive_password_for_test(&self) -> Option<Entity<ArchivePasswordDialog>> {
        self.dialogs
            .archive_password
            .as_ref()
            .map(|slot| slot.dialog.clone())
    }

    fn on_net_dialog(
        &mut self,
        _: &Entity<NetDialog>,
        event: &NetDialogEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(slot) = self.dialogs.net.take() else {
            return;
        };
        self.focus_active(window, cx);
        match event {
            NetDialogEvent::Closed => {
                Leaving::start(
                    self,
                    slot.dialog.clone(),
                    |this| &mut this.dialogs.net_closing,
                    cx,
                );
            }
            NetDialogEvent::UseSystemDialog => self.system_drive_dialog(true, window, cx),
            NetDialogEvent::Connected => {
                // Reload the sidebar drives and reopen the path in the tab that asked to log in.
                self.reload_all_places(cx);
                if let Some((view, path)) = slot.after {
                    view.update(cx, |v, cx| {
                        v.navigate(path, arke_core::NavKind::New, cx);
                    });
                }
            }
            NetDialogEvent::RemoteConnected { place, save } => {
                let url = place.url.clone();
                if *save {
                    let place = place.clone();
                    SettingsStore::global(cx).update(cx, |s, cx| {
                        s.update(|st| st.save_remote_place(place), cx);
                    });
                } else {
                    // Signed in again: keep the saved location's key file up to date.
                    SettingsStore::global(cx).update(cx, |s, cx| {
                        s.update(
                            |st| {
                                if let Some(saved) =
                                    st.remote_places.iter_mut().find(|p| p.url == place.url)
                                {
                                    saved.key_file.clone_from(&place.key_file);
                                }
                            },
                            cx,
                        );
                    });
                }
                // Reopen where sign-in was asked for (that folder, not just the server), or open
                // the new location in the active tab.
                let (view, path) = match slot.after {
                    Some((view, path)) => (view, reopen_path_after_sign_in(path, &place.url)),
                    None => (self.active_view().clone(), url),
                };
                view.update(cx, |v, cx| v.navigate(path, arke_core::NavKind::New, cx));
            }
        }
        cx.notify();
    }

    #[cfg(test)]
    pub(crate) fn net_dialog_for_test(&self) -> Option<Entity<NetDialog>> {
        self.dialogs.net.as_ref().map(|slot| slot.dialog.clone())
    }

    /// Opens the ARC Drive Telegram sign-in panel backed by [`TgRuntime`].
    pub(crate) fn open_tg_auth(
        &mut self,
        initial_state: TgAuthState,
        after: Option<(Entity<Explorer>, PathBuf)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_tg_auth_with_notice(initial_state, None, after, window, cx);
    }

    /// Opens the ARC Drive Telegram sign-in panel with an optional status notice banner (e.g.
    /// when a previously active session expired or was revoked on another device).
    pub(crate) fn open_tg_auth_with_notice(
        &mut self,
        initial_state: TgAuthState,
        notice: Option<gpui::SharedString>,
        after: Option<(Entity<Explorer>, PathBuf)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(bridge) = TgRuntime::bridge(cx) else {
            return;
        };
        let view = cx.new(|cx| {
            let mut v = TgAuthView::new(bridge, initial_state, window, cx);
            if notice.is_some() {
                v.set_notice(notice, cx);
            }
            v
        });
        let events = cx.subscribe_in(&view, window, Self::on_tg_auth);
        self.dialogs.tg_auth = Some(TgAuthSlot {
            view,
            after,
            _events: events,
        });
        cx.notify();
    }

    /// Synchronizes this window with the latest [`TgRuntime`] authentication status:
    /// - While `Checking` or `SettingUpEngine`: stays quiet (no premature login popup flash).
    /// - On `Connected`: silently auto-connects, closes any loading auth sheet, refreshes ARC
    ///   Drive stats, and reloads any open `tg://` panes so files appear immediately.
    /// - On `SignedOut` / `LibraryMissing`: presents the Telegram sign-in modal once per
    ///   transition (and again if a connected session later expires or is revoked remotely).
    pub(crate) fn sync_tg_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.tg_watch.bench {
            return;
        }
        let Some(session) = TgRuntime::session(cx) else {
            return;
        };
        let (status, rev) = {
            let read = session.read(cx);
            (read.status().clone(), read.revision())
        };
        let changed = rev != self.tg_watch.rev_seen;
        self.tg_watch.rev_seen = rev;

        if changed {
            self.sidebar
                .update(cx, super::sidebar::Sidebar::refresh_arc_stats);
        }

        match status {
            TgSessionStatus::Checking | TgSessionStatus::SettingUpEngine => {}
            TgSessionStatus::Connected { .. } => {
                self.tg_watch.prompted = false;
                let dismiss_loading = self.dialogs.tg_auth.as_ref().is_some_and(|slot| {
                    matches!(
                        slot.view.read(cx).state(),
                        TgAuthState::Loading
                            | TgAuthState::SettingUpEngine
                            | TgAuthState::Ready { .. }
                    )
                });
                if dismiss_loading {
                    let _ = self.dialogs.tg_auth.take();
                    self.focus_active(window, cx);
                }
                if changed {
                    self.reload_tg_panes(cx);
                }
            }
            TgSessionStatus::SignedOut { expired } => {
                let notice =
                    expired.then(|| rust_i18n::t!("tg_auth.session_expired").into_owned().into());
                self.prompt_tg_auth_once(TgAuthState::WaitPhoneNumber, notice, window, cx);
            }
            TgSessionStatus::LibraryMissing { reason } => {
                self.prompt_tg_auth_once(
                    TgAuthState::LibraryMissing {
                        reason: Some(reason),
                    },
                    None,
                    window,
                    cx,
                );
            }
            TgSessionStatus::Offline {
                has_cached_session,
                reason,
            } => {
                if has_cached_session {
                    self.tg_watch.prompted = false;
                    if changed {
                        self.reload_tg_panes(cx);
                    }
                } else if !SettingsStore::global(cx)
                    .read(cx)
                    .settings
                    .enable_local_drives
                {
                    self.prompt_tg_auth_once(TgAuthState::Offline { reason }, None, window, cx);
                }
            }
        }
    }

    fn prompt_tg_auth_once(
        &mut self,
        initial_state: TgAuthState,
        notice: Option<gpui::SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tg_watch.prompted
            || self.dialogs.tg_auth().is_some()
            || self.dialogs.tg_logout().is_some()
        {
            return;
        }
        self.tg_watch.prompted = true;
        let view = self.active_view().clone();
        self.open_tg_auth_with_notice(
            initial_state,
            notice,
            Some((view, PathBuf::from(TG_DRIVE_ROOT))),
            window,
            cx,
        );
    }

    /// Refreshes any explorer pane currently positioned on (or failed on) a `tg://` URL.
    fn reload_tg_panes(&self, cx: &mut Context<Self>) {
        for tab in &self.tabs {
            for pane in &tab.panes {
                let target = pane.view.read(cx).display_path().map(Path::to_path_buf);
                if let Some(path) = target
                    && arke_core::remote::RemoteUrl::from_path(&path)
                        .is_some_and(|u| u.scheme.is_telegram())
                {
                    pane.view
                        .update(cx, |v, cx| v.navigate(path, arke_core::NavKind::Refresh, cx));
                }
            }
        }
    }

    /// Opens the ARC Drive logout confirmation dialog backed by [`TgRuntime`].
    pub(crate) fn open_tg_logout(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(bridge) = TgRuntime::bridge(cx) else {
            return;
        };
        let dialog = cx.new(|cx| TgLogoutDialog::new(bridge, window, cx));
        let events = cx.subscribe_in(&dialog, window, Self::on_tg_logout);
        self.dialogs.tg_logout = Some(TgLogoutSlot {
            dialog,
            _events: events,
        });
        cx.notify();
    }

    fn on_tg_auth(
        &mut self,
        _: &Entity<TgAuthView>,
        event: &TgAuthEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(slot) = self.dialogs.tg_auth.take() else {
            return;
        };
        self.focus_active(window, cx);
        match event {
            TgAuthEvent::Authenticated { .. } => {
                self.tg_watch.prompted = false;
                TgRuntime::wake_worker(cx);
                self.reload_all_places(cx);
                self.sidebar
                    .update(cx, super::sidebar::Sidebar::refresh_arc_stats);
                let (view, path) = match slot.after {
                    Some((view, path)) => (view, path),
                    None => (self.active_view().clone(), PathBuf::from(TG_DRIVE_ROOT)),
                };
                view.update(cx, |v, cx| v.navigate(path, arke_core::NavKind::New, cx));
            }
            TgAuthEvent::ContinueOffline => {
                self.sidebar
                    .update(cx, super::sidebar::Sidebar::refresh_arc_stats);
                let (view, path) = match slot.after {
                    Some((view, path)) => (view, path),
                    None => (self.active_view().clone(), PathBuf::from(TG_DRIVE_ROOT)),
                };
                view.update(cx, |v, cx| v.navigate(path, arke_core::NavKind::New, cx));
            }
            TgAuthEvent::Cancelled => {}
        }
        cx.notify();
    }

    fn on_tg_logout(
        &mut self,
        _: &Entity<TgLogoutDialog>,
        event: &TgLogoutEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.dialogs.tg_logout.take().is_none() {
            return;
        }
        self.focus_active(window, cx);
        if *event == TgLogoutEvent::LoggedOut {
            self.tg_watch.prompted = true;
            self.reload_all_places(cx);
            self.sidebar
                .update(cx, super::sidebar::Sidebar::refresh_arc_stats);
            let next_state = match TgRuntime::status(cx) {
                TgSessionStatus::LibraryMissing { reason } => TgAuthState::LibraryMissing {
                    reason: Some(reason),
                },
                _ => TgAuthState::WaitPhoneNumber,
            };
            self.open_tg_auth(next_state, None, window, cx);
        }
        cx.notify();
    }
}
