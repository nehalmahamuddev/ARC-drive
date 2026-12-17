//! Stable COM Class IDs (`CLSID`), Out-of-Process Surrogate `AppID`, and Windows Explorer
//! overlay registration identifiers for the ARC Drive Shell Extension.

use arke_syncd::proto::SyncBadge;

/// Out-of-Process COM Surrogate `AppID` (`DllSurrogate = ""`) shared by all ARC Drive Shell
/// Extension COM classes so COM activates them inside `dllhost.exe` rather than `explorer.exe`.
pub const APPID_ARKE_SHELL_EXT: &str = "{9E3F5A10-7C4B-4D82-A1F0-8B6C3E2D4F00}";

/// Human-readable display name registered under `AppID`.
pub const APPID_DESCRIPTION: &str = "ARC Drive Shell Extension";

/// COM `CLSID` for the Error/Conflict status icon overlay handler.
pub const CLSID_OVERLAY_ERROR: &str = "{9E3F5A10-7C4B-4D82-A1F0-8B6C3E2D4F01}";
/// COM `CLSID` for the Syncing status icon overlay handler.
pub const CLSID_OVERLAY_SYNCING: &str = "{9E3F5A10-7C4B-4D82-A1F0-8B6C3E2D4F02}";
/// COM `CLSID` for the Synced status icon overlay handler.
pub const CLSID_OVERLAY_SYNCED: &str = "{9E3F5A10-7C4B-4D82-A1F0-8B6C3E2D4F03}";
/// COM `CLSID` for the Cloud-only status icon overlay handler.
pub const CLSID_OVERLAY_CLOUD_ONLY: &str = "{9E3F5A10-7C4B-4D82-A1F0-8B6C3E2D4F04}";
/// COM `CLSID` for the ARC Drive File Explorer context menu handler (`IShellExtInit` + `IContextMenu`).
pub const CLSID_CONTEXT_MENU: &str = "{9E3F5A10-7C4B-4D82-A1F0-8B6C3E2D4F10}";

/// Registry subkey name used under `*\shellex\ContextMenuHandlers`,
/// `Directory\shellex\ContextMenuHandlers`, and `Directory\Background\shellex\ContextMenuHandlers`.
pub const CONTEXT_MENU_HANDLER_NAME: &str = "ArkeArcDrive";

/// The four distinct icon overlay handlers registered with Windows File Explorer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OverlayKind {
    /// Highest-priority overlay for sync failures, conflicts, oversized rejections, or safety pauses.
    Error,
    /// Overlay for active uploads or pending debounced local edits.
    Syncing,
    /// Overlay for fully synced items available locally.
    Synced,
    /// Overlay for on-demand cloud-only items in ARC Drive or Smart-Synced folders.
    CloudOnly,
}

impl OverlayKind {
    /// All overlay handlers in descending precedence order.
    pub const ALL: [Self; 4] = [Self::Error, Self::Syncing, Self::Synced, Self::CloudOnly];

    /// Matching daemon [`SyncBadge`] value for this overlay handler.
    pub const fn badge(self) -> SyncBadge {
        match self {
            Self::Error => SyncBadge::Error,
            Self::Syncing => SyncBadge::Syncing,
            Self::Synced => SyncBadge::Synced,
            Self::CloudOnly => SyncBadge::CloudOnly,
        }
    }

    /// Canonical COM `CLSID` string (`{...}`) for this overlay handler.
    pub const fn clsid(self) -> &'static str {
        match self {
            Self::Error => CLSID_OVERLAY_ERROR,
            Self::Syncing => CLSID_OVERLAY_SYNCING,
            Self::Synced => CLSID_OVERLAY_SYNCED,
            Self::CloudOnly => CLSID_OVERLAY_CLOUD_ONLY,
        }
    }

    /// Registry key name under `Explorer\ShellIconOverlayIdentifiers`.
    ///
    /// Leading space + deterministic numeric prefix places our overlays cleanly in priority order
    /// within Windows' 15-slot global overlay table (Error > Syncing > Synced > CloudOnly).
    pub const fn registry_name(self) -> &'static str {
        match self {
            Self::Error => " ArkeArcDrive01Error",
            Self::Syncing => " ArkeArcDrive02Syncing",
            Self::Synced => " ArkeArcDrive03Synced",
            Self::CloudOnly => " ArkeArcDrive04CloudOnly",
        }
    }

    /// Human-readable COM class description.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Error => "ARC Drive Overlay (Error/Conflict)",
            Self::Syncing => "ARC Drive Overlay (Syncing)",
            Self::Synced => "ARC Drive Overlay (Synced)",
            Self::CloudOnly => "ARC Drive Overlay (Cloud-only)",
        }
    }

    /// `IShellIconOverlayIdentifier::GetPriority` value (`0` = highest, `100` = lowest).
    pub const fn priority(self) -> i32 {
        match self {
            Self::Error => 10,
            Self::Syncing => 20,
            Self::Synced => 30,
            Self::CloudOnly => 40,
        }
    }

    /// On-disk `.ico` filename used by `GetOverlayInfo`.
    pub const fn icon_filename(self) -> &'static str {
        match self {
            Self::Error => "arke-overlay-error.ico",
            Self::Syncing => "arke-overlay-syncing.ico",
            Self::Synced => "arke-overlay-synced.ico",
            Self::CloudOnly => "arke-overlay-cloud.ico",
        }
    }

    /// Resolves a COM `CLSID` string to its [`OverlayKind`], if any.
    pub fn from_clsid(clsid: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.clsid().eq_ignore_ascii_case(clsid))
    }

    /// Windows `GUID` for this overlay handler.
    #[cfg(windows)]
    pub const fn guid(self) -> windows_core::GUID {
        match self {
            Self::Error => guid_overlay_error(),
            Self::Syncing => guid_overlay_syncing(),
            Self::Synced => guid_overlay_synced(),
            Self::CloudOnly => guid_overlay_cloud_only(),
        }
    }
}

/// Returns the `(clsid, description)` pairs for all five COM classes hosted in `arke_shell_ext.dll`.
pub const fn all_com_classes() -> [(&'static str, &'static str); 5] {
    [
        (CLSID_OVERLAY_ERROR, OverlayKind::Error.description()),
        (CLSID_OVERLAY_SYNCING, OverlayKind::Syncing.description()),
        (CLSID_OVERLAY_SYNCED, OverlayKind::Synced.description()),
        (
            CLSID_OVERLAY_CLOUD_ONLY,
            OverlayKind::CloudOnly.description(),
        ),
        (CLSID_CONTEXT_MENU, "ARC Drive Context Menu Handler"),
    ]
}

/// Windows `GUID` for [`CLSID_OVERLAY_ERROR`].
#[cfg(windows)]
pub const fn guid_overlay_error() -> windows_core::GUID {
    windows_core::GUID::from_u128(0x9e3f_5a10_7c4b_4d82_a1f0_8b6c_3e2d_4f01)
}

/// Windows `GUID` for [`CLSID_OVERLAY_SYNCING`].
#[cfg(windows)]
pub const fn guid_overlay_syncing() -> windows_core::GUID {
    windows_core::GUID::from_u128(0x9e3f_5a10_7c4b_4d82_a1f0_8b6c_3e2d_4f02)
}

/// Windows `GUID` for [`CLSID_OVERLAY_SYNCED`].
#[cfg(windows)]
pub const fn guid_overlay_synced() -> windows_core::GUID {
    windows_core::GUID::from_u128(0x9e3f_5a10_7c4b_4d82_a1f0_8b6c_3e2d_4f03)
}

/// Windows `GUID` for [`CLSID_OVERLAY_CLOUD_ONLY`].
#[cfg(windows)]
pub const fn guid_overlay_cloud_only() -> windows_core::GUID {
    windows_core::GUID::from_u128(0x9e3f_5a10_7c4b_4d82_a1f0_8b6c_3e2d_4f04)
}

/// Windows `GUID` for [`CLSID_CONTEXT_MENU`].
#[cfg(windows)]
pub const fn guid_context_menu() -> windows_core::GUID {
    windows_core::GUID::from_u128(0x9e3f_5a10_7c4b_4d82_a1f0_8b6c_3e2d_4f10)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn all_clsids_and_overlay_names_are_unique_and_ordered() {
        let mut clsids = BTreeSet::new();
        assert!(clsids.insert(APPID_ARKE_SHELL_EXT));
        for (clsid, _) in all_com_classes() {
            assert!(clsids.insert(clsid), "duplicate CLSID: {clsid}");
        }
        assert_eq!(clsids.len(), 6);

        let names: Vec<&str> = OverlayKind::ALL.iter().map(|k| k.registry_name()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "overlay names must sort in priority order");

        for kind in OverlayKind::ALL {
            assert_eq!(OverlayKind::from_clsid(kind.clsid()), Some(kind));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_guids_match_canonical_clsid_strings() {
        let pairs = [
            (guid_overlay_error(), CLSID_OVERLAY_ERROR),
            (guid_overlay_syncing(), CLSID_OVERLAY_SYNCING),
            (guid_overlay_synced(), CLSID_OVERLAY_SYNCED),
            (guid_overlay_cloud_only(), CLSID_OVERLAY_CLOUD_ONLY),
            (guid_context_menu(), CLSID_CONTEXT_MENU),
        ];
        for (guid, expected) in pairs {
            let formatted = format!("{{{guid:?}}}");
            assert!(
                formatted.eq_ignore_ascii_case(expected),
                "GUID {formatted} did not match {expected}"
            );
        }
    }
}
