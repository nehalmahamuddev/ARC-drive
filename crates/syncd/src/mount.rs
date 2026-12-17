//! Windows virtual drive letter selection and mount/remount lifecycle management for ARC Drive.

use std::fmt;
use std::sync::Arc;

use parking_lot::Mutex;
use thiserror::Error;

use crate::vfs::ReadOnlyVfs;

/// Typed domain error returned by drive letter selection and virtual drive mounting.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MountError {
    /// Drive letter is not a valid ASCII letter `A`–`Z`.
    #[error("invalid Windows drive letter: {0}")]
    InvalidLetter(char),
    /// Requested drive letter is already occupied by another Windows volume.
    #[error("drive letter {0} is already in use")]
    LetterInUse(DriveLetter),
    /// Every drive letter `A`–`Z` is currently in use.
    #[error("no free Windows drive letters available")]
    NoFreeDriveLetter,
    /// WinFsp kernel driver or `winfsp` build feature is not available on this machine.
    #[error("WinFsp virtual drive driver unavailable: {0}")]
    DriverUnavailable(String),
    /// Mounting the virtual volume on `letter` failed.
    #[error("failed to mount ARC Drive on {letter}: {reason}")]
    MountFailed {
        /// Target drive letter.
        letter: DriveLetter,
        /// Driver or OS error summary.
        reason: String,
    },
    /// Unmounting the virtual volume failed.
    #[error("failed to unmount ARC Drive from {letter}: {reason}")]
    UnmountFailed {
        /// Currently mounted drive letter.
        letter: DriveLetter,
        /// Driver or OS error summary.
        reason: String,
    },
}

/// Validated uppercase Windows drive letter (`A`–`Z`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DriveLetter(char);

impl DriveLetter {
    /// Validates and normalizes an ASCII drive letter (`'a'..='z'` or `'A'..='Z'`).
    pub fn new(ch: char) -> Result<Self, MountError> {
        let upper = ch.to_ascii_uppercase();
        if upper.is_ascii_uppercase() {
            Ok(Self(upper))
        } else {
            Err(MountError::InvalidLetter(ch))
        }
    }

    /// Returns the uppercase ASCII letter (`'A'`–`'Z'`).
    pub const fn as_char(self) -> char {
        self.0
    }

    /// Returns the bitmask position matching Win32 `GetLogicalDrives()` (`A=1<<0`, `Z=1<<25`).
    pub const fn bit(self) -> u32 {
        1u32 << ((self.0 as u8) - b'A')
    }

    /// Mount point form accepted by WinFsp (`"A:"`).
    pub fn mount_point(self) -> String {
        format!("{}:", self.0)
    }

    /// Display root path form shown in File Explorer (`"A:\\"`).
    pub fn root_path(self) -> String {
        format!("{}:\\", self.0)
    }
}

impl fmt::Display for DriveLetter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:\\", self.0)
    }
}

/// Selects a free drive letter given a Win32-style `in_use_mask` (`A=1<<0` .. `Z=1<<25`).
///
/// - When `preferred` is `Some(letter)`, returns `letter` if free or [`MountError::LetterInUse`].
/// - When `preferred` is `None`, auto-selects the first free letter starting at `A:` (skipping
///   `C:` unless it is the only free letter).
pub fn pick_free_drive_letter(
    preferred: Option<DriveLetter>,
    in_use_mask: u32,
) -> Result<DriveLetter, MountError> {
    if let Some(letter) = preferred {
        if in_use_mask & letter.bit() != 0 {
            return Err(MountError::LetterInUse(letter));
        }
        return Ok(letter);
    }

    // Prefer A:, B:, D:..=Z: before ever considering C: (Windows system volume).
    for byte in (b'A'..=b'Z')
        .filter(|&b| b != b'C')
        .chain(std::iter::once(b'C'))
    {
        let letter = DriveLetter(char::from(byte));
        if in_use_mask & letter.bit() == 0 {
            return Ok(letter);
        }
    }
    Err(MountError::NoFreeDriveLetter)
}

/// Probes which drive letters are currently occupied on the host OS.
pub trait DriveProbe: Send + Sync + 'static {
    /// Returns a 26-bit mask of occupied drive letters (`A=1<<0` .. `Z=1<<25`).
    fn in_use_mask(&self) -> u32;
}

/// Production [`DriveProbe`] backed by Win32 `GetLogicalDrives()` on Windows.
pub struct SystemDriveProbe;

impl DriveProbe for SystemDriveProbe {
    fn in_use_mask(&self) -> u32 {
        #[cfg(windows)]
        {
            // SAFETY: GetLogicalDrives takes no pointers and returns a 26-bit drive mask.
            unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() }
        }
        #[cfg(not(windows))]
        {
            // Reserve C: on non-Windows hosts for consistent dry-run testing.
            1u32 << (b'C' - b'A')
        }
    }
}

/// Handle to one live mounted virtual drive volume.
pub trait MountedVolume: Send {
    /// Drive letter on which this volume is currently mounted.
    fn drive_letter(&self) -> DriveLetter;

    /// Filesystem root path of this mounted volume (defaults to `<Letter>:\`).
    fn root_path(&self) -> String {
        self.drive_letter().root_path()
    }

    /// Cleanly unmounts this virtual drive volume without touching cloud data or `Trash`.
    fn unmount(self: Box<Self>) -> Result<(), MountError>;
}

/// Strategy for mounting [`ReadOnlyVfs`] onto a Windows drive letter (WinFsp in production, fake
/// mounter in tests).
pub trait VolumeMounter: Send + Sync + 'static {
    /// Mounts `vfs` on `letter` and returns a live [`MountedVolume`] guard.
    fn mount(
        &self,
        letter: DriveLetter,
        vfs: Arc<ReadOnlyVfs>,
    ) -> Result<Box<dyn MountedVolume>, MountError>;
}

/// Fallback [`VolumeMounter`] used when WinFsp is not compiled in or its kernel driver is absent.
pub struct UnavailableWinFspMounter {
    reason: String,
}

impl UnavailableWinFspMounter {
    /// Creates a fallback mounter that reports `reason` on mount attempts.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl VolumeMounter for UnavailableWinFspMounter {
    fn mount(
        &self,
        _letter: DriveLetter,
        _vfs: Arc<ReadOnlyVfs>,
    ) -> Result<Box<dyn MountedVolume>, MountError> {
        Err(MountError::DriverUnavailable(self.reason.clone()))
    }
}

/// Coordinates mounting, clean remounting with rollback on failure, and safe unmounting of the
/// ARC Drive virtual volume inside `arke-syncd`.
pub struct MountManager {
    vfs: Arc<ReadOnlyVfs>,
    mounter: Arc<dyn VolumeMounter>,
    probe: Arc<dyn DriveProbe>,
    active: Mutex<Option<Box<dyn MountedVolume>>>,
}

impl MountManager {
    /// Creates a new [`MountManager`] ready to mount `vfs`.
    pub fn new(
        vfs: Arc<ReadOnlyVfs>,
        mounter: Arc<dyn VolumeMounter>,
        probe: Arc<dyn DriveProbe>,
    ) -> Arc<Self> {
        Arc::new(Self {
            vfs,
            mounter,
            probe,
            active: Mutex::new(None),
        })
    }

    /// Returns the currently mounted [`DriveLetter`], if mounted.
    pub fn mounted_drive_letter(&self) -> Option<DriveLetter> {
        self.active.lock().as_ref().map(|vol| vol.drive_letter())
    }

    /// Returns the filesystem root path of the currently mounted volume, if mounted.
    pub fn mounted_root_path(&self) -> Option<String> {
        self.active.lock().as_ref().map(|vol| vol.root_path())
    }

    /// Returns `true` when a virtual volume is actively mounted AND still visible on the host
    /// drive probe (returns `false` if unmounted or unexpectedly disconnected).
    pub fn is_mounted_healthy(&self) -> bool {
        let Some(letter) = self.mounted_drive_letter() else {
            return false;
        };
        (self.probe.in_use_mask() & letter.bit()) != 0
    }

    /// Mounts ARC Drive on `preferred` (or auto-selects a free drive letter when `None`).
    ///
    /// Delegates to [`Self::remount`] so already-mounted drives transition cleanly.
    pub fn mount(&self, preferred: Option<DriveLetter>) -> Result<DriveLetter, MountError> {
        self.remount(preferred)
    }

    /// Cleanly unmounts any existing virtual drive letter and mounts on `preferred` (or keeps the
    /// currently mounted letter when `preferred` is `None` so app restarts never relocate an
    /// active auto-mounted volume mid-session).
    ///
    /// If mounting the new letter fails, attempts to restore the previous drive letter so the user
    /// does not lose drive access.
    pub fn remount(&self, preferred: Option<DriveLetter>) -> Result<DriveLetter, MountError> {
        let mut active = self.active.lock();
        let previous_letter = active.as_ref().map(|vol| vol.drive_letter());

        // When already mounted and the caller asks for Auto (`None`) or the exact same letter,
        // keep the existing live mount stable instead of unmounting and relocating mid-session.
        if let Some(current) = previous_letter
            && (preferred.is_none() || preferred == Some(current))
        {
            return Ok(current);
        }

        // Compute the post-unmount occupied mask before tearing down the live volume so an
        // occupied target letter fails immediately without disturbing the current mount.
        let mut mask = self.probe.in_use_mask();
        if let Some(prev) = previous_letter {
            mask &= !prev.bit();
        }
        let target = pick_free_drive_letter(preferred, mask)?;
        if previous_letter == Some(target) {
            return Ok(target);
        }

        if let Some(old_vol) = active.take() {
            old_vol.unmount()?;
        }

        match self.mounter.mount(target, Arc::clone(&self.vfs)) {
            Ok(new_vol) => {
                *active = Some(new_vol);
                drop(active);
                Ok(target)
            }
            Err(err) => {
                if let Some(prev) = previous_letter {
                    match self.mounter.mount(prev, Arc::clone(&self.vfs)) {
                        Ok(restored) => {
                            *active = Some(restored);
                        }
                        Err(restore_err) => {
                            log::warn!(
                                "failed to restore previous ARC Drive letter {prev}: {restore_err}"
                            );
                        }
                    }
                }
                drop(active);
                Err(err)
            }
        }
    }

    /// Cleanly unmounts the active virtual drive without deleting any cloud files or `Trash`.
    pub fn unmount(&self) -> Result<(), MountError> {
        let existing = self.active.lock().take();
        if let Some(vol) = existing {
            vol.unmount()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use parking_lot::Mutex;

    use super::*;
    use crate::vfs::{ReadOnlyVfs, VfsBackend, VfsError, VfsNodeInfo, VfsVolumeInfo};

    struct DummyVfsBackend;

    impl VfsBackend for DummyVfsBackend {
        fn stat(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
            Ok(VfsNodeInfo::directory(drive_path, drive_path, 0, 0))
        }
        fn list_dir(&self, _drive_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
            Ok(Vec::new())
        }
        fn hydrate(&self, drive_path: &str) -> Result<PathBuf, VfsError> {
            Err(VfsError::NotFound(drive_path.to_owned()))
        }
        fn volume_info(&self) -> Result<VfsVolumeInfo, VfsError> {
            Ok(VfsVolumeInfo {
                total_bytes: 1024,
                free_bytes: 1024,
                label: "ARC Drive".to_owned(),
            })
        }
    }

    struct FakeProbe(Arc<AtomicU32>);

    impl DriveProbe for FakeProbe {
        fn in_use_mask(&self) -> u32 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct FakeMountedVolume {
        letter: DriveLetter,
        mask: Arc<AtomicU32>,
        events: Arc<Mutex<Vec<String>>>,
    }

    impl MountedVolume for FakeMountedVolume {
        fn drive_letter(&self) -> DriveLetter {
            self.letter
        }

        fn unmount(self: Box<Self>) -> Result<(), MountError> {
            self.mask.fetch_and(!self.letter.bit(), Ordering::SeqCst);
            self.events
                .lock()
                .push(format!("unmount:{}", self.letter.as_char()));
            Ok(())
        }
    }

    struct FakeMounter {
        mask: Arc<AtomicU32>,
        fail_letter: Mutex<Option<DriveLetter>>,
        events: Arc<Mutex<Vec<String>>>,
    }

    impl FakeMounter {
        fn new(initial_mask: u32) -> (Arc<Self>, Arc<AtomicU32>) {
            let mask = Arc::new(AtomicU32::new(initial_mask));
            let mounter = Arc::new(Self {
                mask: Arc::clone(&mask),
                fail_letter: Mutex::new(None),
                events: Arc::new(Mutex::new(Vec::new())),
            });
            (mounter, mask)
        }
    }

    impl VolumeMounter for FakeMounter {
        fn mount(
            &self,
            letter: DriveLetter,
            _vfs: Arc<ReadOnlyVfs>,
        ) -> Result<Box<dyn MountedVolume>, MountError> {
            if *self.fail_letter.lock() == Some(letter) {
                self.events
                    .lock()
                    .push(format!("mount_fail:{}", letter.as_char()));
                return Err(MountError::MountFailed {
                    letter,
                    reason: "simulated driver failure".to_owned(),
                });
            }
            self.mask.fetch_or(letter.bit(), Ordering::SeqCst);
            self.events
                .lock()
                .push(format!("mount:{}", letter.as_char()));
            Ok(Box::new(FakeMountedVolume {
                letter,
                mask: Arc::clone(&self.mask),
                events: Arc::clone(&self.events),
            }))
        }
    }

    fn mask_for(letters: &[char]) -> u32 {
        letters.iter().fold(0u32, |acc, &ch| {
            acc | DriveLetter::new(ch).expect("valid letter").bit()
        })
    }

    #[test]
    fn picks_auto_free_letter_starting_at_a_or_next_available_and_honors_preferred() {
        // C: and D: in use -> auto picks A:
        let mask = mask_for(&['C', 'D']);
        let auto = pick_free_drive_letter(None, mask).expect("auto letter");
        assert_eq!(auto.as_char(), 'A');
        assert_eq!(auto.mount_point(), "A:");
        assert_eq!(auto.root_path(), r"A:\");

        // A:, B:, C:, D: in use -> auto picks E:
        let busy = mask_for(&['A', 'B', 'C', 'D']);
        assert_eq!(pick_free_drive_letter(None, busy).unwrap().as_char(), 'E');

        // Explicit preferred free letter is honored.
        let pref = DriveLetter::new('g').expect("lowercase normalized");
        assert_eq!(pref.as_char(), 'G');
        assert_eq!(
            pick_free_drive_letter(Some(pref), busy).unwrap().as_char(),
            'G'
        );

        // Preferred letter already in use returns LetterInUse.
        let err = pick_free_drive_letter(Some(DriveLetter::new('D').unwrap()), busy).unwrap_err();
        assert!(matches!(err, MountError::LetterInUse(l) if l.as_char() == 'D'));

        // All 26 letters in use -> NoFreeDriveLetter.
        let all_used = (1u32 << 26) - 1;
        assert!(matches!(
            pick_free_drive_letter(None, all_used).unwrap_err(),
            MountError::NoFreeDriveLetter
        ));
    }

    #[test]
    fn remount_cleanly_unmounts_old_letter_and_rolls_back_on_failure() {
        let (mounter, mask) = FakeMounter::new(mask_for(&['C', 'D']));
        let probe = Arc::new(FakeProbe(Arc::clone(&mask)));
        let vfs = ReadOnlyVfs::new(Arc::new(DummyVfsBackend));
        let mgr = MountManager::new(
            vfs,
            Arc::clone(&mounter) as Arc<dyn VolumeMounter>,
            probe as Arc<dyn DriveProbe>,
        );

        // Initial auto mount chooses A:\
        let first = mgr.mount(None).expect("initial mount");
        assert_eq!(first.as_char(), 'A');
        assert_eq!(mgr.mounted_drive_letter(), Some(first));

        // Remounting to same letter is an idempotent no-op.
        let same = mgr.remount(Some(first)).expect("idempotent remount");
        assert_eq!(same, first);

        // Changing to G:\ unmounts A:\ cleanly, then mounts G:\
        let g = DriveLetter::new('G').unwrap();
        let next = mgr.remount(Some(g)).expect("remount G");
        assert_eq!(next, g);
        assert_eq!(mgr.mounted_drive_letter(), Some(g));

        // Passing Auto (None) while already mounted keeps G:\ stable (e.g. across app restarts).
        assert_eq!(mgr.remount(None).expect("stable auto remount"), g);
        assert_eq!(
            mounter.events.lock().as_slice(),
            &["mount:A", "unmount:A", "mount:G"]
        );

        // Failing to mount Z:\ rolls back to G:\ without leaving the user unmounted.
        let z = DriveLetter::new('Z').unwrap();
        *mounter.fail_letter.lock() = Some(z);
        let err = mgr.remount(Some(z)).unwrap_err();
        assert!(matches!(err, MountError::MountFailed { letter, .. } if letter == z));
        assert_eq!(
            mgr.mounted_drive_letter(),
            Some(g),
            "failed remount must restore previous mounted drive letter"
        );

        // Clean unmount releases the drive letter.
        mgr.unmount().expect("clean unmount");
        assert_eq!(mgr.mounted_drive_letter(), None);
        assert_eq!(mask.load(Ordering::SeqCst) & g.bit(), 0);
    }
}
