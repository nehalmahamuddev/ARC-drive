//! The notification area icon of the resident Arke (Windows: `windows/tray.rs`): what it can
//! ask of Arke.

/// What the icon or its menu asks for; queued for the UI thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayCommand {
    /// Toggle the centralized ARC Drive System Tray Sync Popover near the notification area.
    TogglePopover {
        /// Optional screen-space X coordinate of the tray click anchor (logical pixels).
        anchor_x: Option<i32>,
        /// Optional screen-space Y coordinate of the tray click anchor (logical pixels).
        anchor_y: Option<i32>,
    },
    /// Open a new window
    Open,
    /// Switch "Open folders in Arke" (the setting) on or off
    ToggleTakeover,
    /// Quit Arke
    Quit,
    /// Show the update that was found (its notes and Download)
    Update,
}
