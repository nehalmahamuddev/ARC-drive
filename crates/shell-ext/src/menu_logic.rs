//! Pure context menu planning and command execution logic shared between the Win32 COM
//! `IContextMenu` handler and cross-platform unit tests.

use crate::ipc::{ShellBackend, ShellIpcError};

/// Action exposed by the ARC Drive Windows File Explorer right-click context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MenuAction {
    /// Download and pin selected ARC Drive / Smart-Synced items locally (`Pin to device`).
    PinToDevice,
    /// Evict cached bytes or transition a synced local folder to Smart Sync (`Free up space`).
    FreeUpSpace,
    /// Register an unsynced local Windows folder for two-way sync with ARC Drive.
    SyncFolderWithArcDrive,
}

impl MenuAction {
    /// Display label rendered in Windows File Explorer's right-click menu.
    pub const fn title(self) -> &'static str {
        match self {
            Self::PinToDevice => "Pin to device",
            Self::FreeUpSpace => "Free up space",
            Self::SyncFolderWithArcDrive => "Sync this folder with ARC Drive",
        }
    }

    /// Canonical language-independent command verb returned via `GetCommandString`.
    pub const fn verb(self) -> &'static str {
        match self {
            Self::PinToDevice => "arke.pin_to_device",
            Self::FreeUpSpace => "arke.free_up_space",
            Self::SyncFolderWithArcDrive => "arke.sync_folder",
        }
    }

    /// Status-bar help text returned via `GetCommandString(GCS_HELPTEXT*)`.
    pub const fn help_text(self) -> &'static str {
        match self {
            Self::PinToDevice => "Download and keep a local copy on this device for offline access",
            Self::FreeUpSpace => "Remove local cached copies while keeping files in ARC Drive",
            Self::SyncFolderWithArcDrive => {
                "Keep this local folder synchronized two-way with ARC Drive"
            }
        }
    }

    /// Parses a canonical verb string back into its [`MenuAction`].
    pub fn from_verb(verb: &str) -> Option<Self> {
        let trimmed = verb.trim();
        [
            Self::PinToDevice,
            Self::FreeUpSpace,
            Self::SyncFolderWithArcDrive,
        ]
        .into_iter()
        .find(|action| action.verb().eq_ignore_ascii_case(trimmed))
    }
}

/// Planned menu items and target paths for a single Windows Explorer right-click invocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextMenuPlan {
    /// Filesystem paths selected (or the folder background path) when the menu opened.
    pub targets: Vec<String>,
    /// Ordered context menu actions to insert into the Explorer `HMENU`.
    pub items: Vec<MenuAction>,
}

impl ContextMenuPlan {
    /// Returns `true` when no ARC Drive commands apply to the current selection.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Computes the exact ARC Drive context menu entries for `paths` by querying `backend`.
///
/// Fails open (returns an empty [`ContextMenuPlan`]) when `arke-syncd` is stopped or unreachable
/// so Explorer's right-click menu always opens instantaneously.
pub fn plan_context_menu(backend: &dyn ShellBackend, paths: &[String]) -> ContextMenuPlan {
    let targets: Vec<String> = paths
        .iter()
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
        .collect();
    if targets.is_empty() {
        return ContextMenuPlan::default();
    }

    let mut states = Vec::with_capacity(targets.len());
    for target in &targets {
        let Ok(state) = backend.query_shell_state(target) else {
            return ContextMenuPlan::default();
        };
        states.push(state);
    }

    let mut items = Vec::new();
    if states.iter().all(|s| s.actions.pin_to_device) {
        items.push(MenuAction::PinToDevice);
    }
    if states.iter().all(|s| s.actions.free_up_space) {
        items.push(MenuAction::FreeUpSpace);
    }
    if states.len() == 1 && states[0].actions.sync_folder {
        items.push(MenuAction::SyncFolderWithArcDrive);
    }

    ContextMenuPlan { targets, items }
}

/// Executes a chosen [`MenuAction`] against every target path over `backend`.
///
/// Continues attempting remaining items in a multi-selection even if an earlier item fails,
/// invalidating every touched path and returning the first error encountered (if any).
pub fn execute_menu_action(
    backend: &dyn ShellBackend,
    action: MenuAction,
    targets: &[String],
) -> Result<(), ShellIpcError> {
    let mut first_err: Option<ShellIpcError> = None;
    for target in targets {
        let res = match action {
            MenuAction::PinToDevice => backend.pin_to_device(target),
            MenuAction::FreeUpSpace => backend.free_up_space(target),
            MenuAction::SyncFolderWithArcDrive => backend.register_sync_folder(target),
        };
        backend.invalidate_path(target);
        if let Err(err) = res
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    first_err.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use arke_syncd::proto::{ShellItemState, ShellMenuCapabilities, ShellPathKind, SyncBadge};
    use parking_lot::Mutex;

    use super::*;

    struct FakeBackend {
        states: HashMap<String, ShellItemState>,
        offline: bool,
        pinned: Mutex<Vec<String>>,
        freed: Mutex<Vec<String>>,
        registered: Mutex<Vec<String>>,
    }

    impl FakeBackend {
        fn new(states: HashMap<String, ShellItemState>) -> Self {
            Self {
                states,
                offline: false,
                pinned: Mutex::new(Vec::new()),
                freed: Mutex::new(Vec::new()),
                registered: Mutex::new(Vec::new()),
            }
        }
    }

    impl ShellBackend for FakeBackend {
        fn query_shell_state(&self, path: &str) -> Result<ShellItemState, ShellIpcError> {
            if self.offline {
                return Err(ShellIpcError::Unavailable("stopped".to_owned()));
            }
            Ok(self.states.get(path).cloned().unwrap_or_default())
        }

        fn pin_to_device(&self, path: &str) -> Result<(), ShellIpcError> {
            self.pinned.lock().push(path.to_owned());
            Ok(())
        }

        fn free_up_space(&self, path: &str) -> Result<(), ShellIpcError> {
            self.freed.lock().push(path.to_owned());
            Ok(())
        }

        fn register_sync_folder(&self, local_path: &str) -> Result<(), ShellIpcError> {
            self.registered.lock().push(local_path.to_owned());
            Ok(())
        }
    }

    #[test]
    fn plans_and_executes_arc_drive_and_smart_sync_commands() -> Result<(), ShellIpcError> {
        let virtual_state = ShellItemState {
            badge: SyncBadge::CloudOnly,
            kind: ShellPathKind::VirtualDrive,
            drive_path: Some("/Docs/spec.pdf".to_owned()),
            is_folder: false,
            actions: ShellMenuCapabilities {
                pin_to_device: true,
                free_up_space: true,
                sync_folder: false,
            },
        };
        let smart_state = ShellItemState {
            badge: SyncBadge::Synced,
            kind: ShellPathKind::SmartSyncedFolder,
            drive_path: Some("/Computers/PC/Work/notes.md".to_owned()),
            is_folder: false,
            actions: ShellMenuCapabilities {
                pin_to_device: true,
                free_up_space: true,
                sync_folder: false,
            },
        };
        let unsynced_folder = ShellItemState {
            badge: SyncBadge::None,
            kind: ShellPathKind::Unmanaged,
            drive_path: None,
            is_folder: true,
            actions: ShellMenuCapabilities {
                pin_to_device: false,
                free_up_space: false,
                sync_folder: true,
            },
        };

        let backend = FakeBackend::new(HashMap::from([
            (r"A:\Docs\spec.pdf".to_owned(), virtual_state),
            (r"D:\Work\notes.md".to_owned(), smart_state),
            (r"D:\Photos".to_owned(), unsynced_folder),
        ]));

        // Multi-selection across ARC Drive and Smart-Synced folder exposes Pin + Free up space.
        let plan = plan_context_menu(
            &backend,
            &[
                r"A:\Docs\spec.pdf".to_owned(),
                r"D:\Work\notes.md".to_owned(),
            ],
        );
        assert_eq!(
            plan.items,
            vec![MenuAction::PinToDevice, MenuAction::FreeUpSpace]
        );
        execute_menu_action(&backend, MenuAction::PinToDevice, &plan.targets)?;
        execute_menu_action(&backend, MenuAction::FreeUpSpace, &plan.targets)?;
        assert_eq!(backend.pinned.lock().len(), 2);
        assert_eq!(backend.freed.lock().len(), 2);

        // Single unsynced local folder exposes "Sync this folder with ARC Drive".
        let unsynced_plan = plan_context_menu(&backend, &[r"D:\Photos".to_owned()]);
        assert_eq!(
            unsynced_plan.items,
            vec![MenuAction::SyncFolderWithArcDrive]
        );
        execute_menu_action(
            &backend,
            MenuAction::SyncFolderWithArcDrive,
            &unsynced_plan.targets,
        )?;
        assert_eq!(backend.registered.lock().as_slice(), &[r"D:\Photos"]);

        // Verb round-trip check.
        for action in [
            MenuAction::PinToDevice,
            MenuAction::FreeUpSpace,
            MenuAction::SyncFolderWithArcDrive,
        ] {
            assert_eq!(MenuAction::from_verb(action.verb()), Some(action));
        }
        Ok(())
    }

    #[test]
    fn returns_empty_menu_when_daemon_is_offline() {
        let mut backend = FakeBackend::new(HashMap::new());
        backend.offline = true;
        let plan = plan_context_menu(&backend, &[r"A:\Docs\spec.pdf".to_owned()]);
        assert!(plan.is_empty());
    }
}
