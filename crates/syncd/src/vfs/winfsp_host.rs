//! Feature-gated WinFsp `FileSystemContext` and `VolumeMounter` adapter over [`ReadOnlyVfs`].
//!
//! Enabled via `cargo build -p arke-syncd --features winfsp` on Windows machines with WinFsp SDK,
//! LLVM/libclang, and MSVC C++ Build Tools installed.

use std::ffi::c_void;
use std::sync::Arc;

use windows::Win32::Foundation::{
    STATUS_ACCESS_DENIED, STATUS_FILE_IS_A_DIRECTORY, STATUS_MEDIA_WRITE_PROTECTED,
    STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_UNEXPECTED_IO_ERROR,
};
use windows::Win32::Security::GetSecurityDescriptorLength;
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA,
    FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC,
    WRITE_OWNER,
};
use winfsp::U16CStr;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, Result as FspResult};

use crate::mount::{DriveLetter, MountError, MountedVolume, VolumeMounter};
use crate::sec::{SecurityDescriptor, current_user_sid};
use crate::vfs::{AccessIntent, OpenHandle, ReadOnlyVfs, VfsError, VfsNodeInfo, build_vfs_sddl};

/// Windows FILETIME ticks (100 ns) between 1601-01-01 and Unix epoch 1970-01-01.
const FILETIME_UNIX_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

/// Bitmask of access rights that imply write, delete, or metadata mutation.
const WRITE_RIGHTS_MASK: u32 = FILE_WRITE_DATA.0
    | FILE_APPEND_DATA.0
    | FILE_WRITE_EA.0
    | FILE_WRITE_ATTRIBUTES.0
    | FILE_ADD_FILE.0
    | FILE_ADD_SUBDIRECTORY.0
    | FILE_DELETE_CHILD.0
    | DELETE.0
    | WRITE_DAC.0
    | WRITE_OWNER.0;

fn map_vfs_error(err: VfsError) -> FspError {
    match err {
        VfsError::NotFound(_) => FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND.0),
        VfsError::NotADirectory(_) => FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY.0),
        VfsError::IsADirectory(_) => FspError::NTSTATUS(STATUS_FILE_IS_A_DIRECTORY.0),
        VfsError::InvalidPath(_) => FspError::NTSTATUS(STATUS_OBJECT_NAME_INVALID.0),
        VfsError::AccessDenied(_) => FspError::NTSTATUS(STATUS_ACCESS_DENIED.0),
        VfsError::ReadOnly(_) => FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED.0),
        VfsError::Backend(_) | VfsError::Io(_) => FspError::NTSTATUS(STATUS_UNEXPECTED_IO_ERROR.0),
    }
}

fn epoch_ms_to_filetime(ms: i64) -> u64 {
    let positive_ms = ms.max(0).cast_unsigned();
    positive_ms
        .saturating_mul(10_000)
        .saturating_add(FILETIME_UNIX_EPOCH_OFFSET)
}

fn fill_file_info(node: &VfsNodeInfo, dst: &mut FileInfo) {
    dst.file_attributes = node.attributes;
    dst.file_size = node.size;
    dst.allocation_size = node.size.div_ceil(4096).saturating_mul(4096);
    dst.creation_time = epoch_ms_to_filetime(node.created_at_ms);
    dst.last_write_time = epoch_ms_to_filetime(node.modified_at_ms);
    dst.last_access_time = dst.last_write_time;
    dst.change_time = dst.last_write_time;
}

fn write_sd_bytes(sd: &SecurityDescriptor, dst: Option<&mut [c_void]>) -> u64 {
    // SAFETY: sd.0 is a valid self-relative Windows security descriptor.
    let len = unsafe { GetSecurityDescriptorLength(sd.0) } as usize;
    if let Some(buf) = dst
        && buf.len() >= len
    {
        // SAFETY: sd.0 is valid for `len` bytes and `buf` has at least `len` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(sd.0.0.cast::<u8>(), buf.as_mut_ptr().cast::<u8>(), len);
        }
    }
    len as u64
}

/// Per-open handle holding VFS metadata/hydration state plus a persistent [`DirBuffer`] for
/// paginated directory enumeration without re-querying `Metadata Cache` on every batch.
pub struct WinFspHandle {
    inner: OpenHandle,
    dir_buffer: DirBuffer,
}

/// Thin WinFsp [`FileSystemContext`] delegating all logic to [`ReadOnlyVfs`].
pub struct ArcDriveWinFspContext {
    vfs: Arc<ReadOnlyVfs>,
    user_sid: String,
}

impl ArcDriveWinFspContext {
    /// Creates a new WinFsp context restricted to the current Windows user's SID.
    pub fn new(vfs: Arc<ReadOnlyVfs>) -> Result<Self, MountError> {
        let user_sid = current_user_sid().ok_or_else(|| {
            MountError::DriverUnavailable("cannot resolve current Windows user SID".to_owned())
        })?;
        Ok(Self { vfs, user_sid })
    }

    fn security_descriptor_for(&self, win_path: &str) -> FspResult<SecurityDescriptor> {
        let sddl = build_vfs_sddl(&self.user_sid, win_path).map_err(map_vfs_error)?;
        SecurityDescriptor::from_sddl(&sddl).map_err(|err| {
            log::warn!("failed to parse VFS security descriptor for {win_path}: {err}");
            FspError::NTSTATUS(STATUS_ACCESS_DENIED.0)
        })
    }
}

impl FileSystemContext for ArcDriveWinFspContext {
    type FileContext = WinFspHandle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let path = file_name.to_string_lossy();
        let node = self.vfs.stat_path(&path).map_err(map_vfs_error)?;
        let sd = self.security_descriptor_for(&path)?;
        let sz_security_descriptor = write_sd_bytes(&sd, security_descriptor);
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor,
            attributes: node.attributes,
        })
    }

    fn get_security(
        &self,
        context: &Self::FileContext,
        security_descriptor: Option<&mut [c_void]>,
    ) -> FspResult<u64> {
        let sd = self.security_descriptor_for(&context.inner.info().path)?;
        Ok(write_sd_bytes(&sd, security_descriptor))
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        granted_access: FILE_ACCESS_RIGHTS,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let path = file_name.to_string_lossy();
        let intent = if (granted_access.0 & WRITE_RIGHTS_MASK) != 0 {
            AccessIntent::Write
        } else {
            AccessIntent::ReadData
        };
        let inner = self.vfs.open(&path, intent).map_err(map_vfs_error)?;
        fill_file_info(inner.info(), file_info.as_mut());
        Ok(WinFspHandle {
            inner,
            dir_buffer: DirBuffer::new(),
        })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn get_file_info(
        &self,
        context: &Self::FileContext,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        fill_file_info(context.inner.info(), file_info);
        Ok(())
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        let info = self.vfs.volume_info().map_err(map_vfs_error)?;
        out_volume_info.total_size = info.total_bytes;
        out_volume_info.free_size = info.free_bytes;
        out_volume_info.set_volume_label(&info.label);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        let n = self
            .vfs
            .read_at(&context.inner, offset, buffer)
            .map_err(map_vfs_error)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        if let Ok(mut lock) = context.dir_buffer.acquire(marker.is_none(), None) {
            let entries = self
                .vfs
                .list_directory(&context.inner.info().path)
                .map_err(map_vfs_error)?;
            for entry in &entries {
                let mut info = DirInfo::new();
                info.set_name(&entry.name)?;
                fill_file_info(entry, info.file_info_mut());
                lock.write(&mut info)?;
            }
        }
        Ok(context.dir_buffer.read(marker, buffer))
    }
}

struct WinFspMountedVolume {
    letter: DriveLetter,
    host: FileSystemHost<ArcDriveWinFspContext>,
}

impl MountedVolume for WinFspMountedVolume {
    fn drive_letter(&self) -> DriveLetter {
        self.letter
    }

    fn unmount(mut self: Box<Self>) -> Result<(), MountError> {
        self.host.unmount();
        self.host.stop();
        Ok(())
    }
}

/// Production [`VolumeMounter`] that mounts [`ReadOnlyVfs`] via the WinFsp user-mode driver.
pub struct WinFspMounter;

impl VolumeMounter for WinFspMounter {
    fn mount(
        &self,
        letter: DriveLetter,
        vfs: Arc<ReadOnlyVfs>,
    ) -> Result<Box<dyn MountedVolume>, MountError> {
        winfsp::winfsp_init_or_die();
        let ctx = ArcDriveWinFspContext::new(vfs)?;
        let mut params = VolumeParams::new();
        params
            .sector_size(4096)
            .sectors_per_allocation_unit(1)
            .read_only_volume(true)
            .filesystem_name("ARC Drive");

        let mut host = FileSystemHost::new(params, ctx).map_err(|err| MountError::MountFailed {
            letter,
            reason: err.to_string(),
        })?;
        host.mount(letter.mount_point())
            .map_err(|err| MountError::MountFailed {
                letter,
                reason: err.to_string(),
            })?;
        host.start().map_err(|err| MountError::MountFailed {
            letter,
            reason: err.to_string(),
        })?;
        Ok(Box::new(WinFspMountedVolume { letter, host }))
    }
}
