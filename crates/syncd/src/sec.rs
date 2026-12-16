//! Windows security helpers for current-user Named Pipe DACLs, synchronous pipe I/O, and
//! single-instance locking, plus cross-platform Windows SID validation.

#[cfg(windows)]
use std::io::{self, Read, Write};

#[cfg(windows)]
use arke_core::wide;
#[cfg(windows)]
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HLOCAL, LocalFree,
};
#[cfg(windows)]
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
#[cfg(windows)]
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
#[cfg(windows)]
use windows::Win32::System::Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken};
#[cfg(windows)]
use windows::core::{Owned, PCWSTR, PWSTR};

/// Default single-instance mutex name scoped to the current Windows user session (`Local\`).
#[cfg(windows)]
pub const DEFAULT_INSTANCE_MUTEX: &str = r"Local\arke-syncd-instance";

/// Owns a Windows `HANDLE` and closes it on drop.
#[cfg(windows)]
pub struct OwnedHandle(pub HANDLE);

// SAFETY: a Windows HANDLE is a kernel object reference usable from any thread.
#[cfg(windows)]
unsafe impl Send for OwnedHandle {}
// SAFETY: a Windows HANDLE is safe to share across threads for synchronized I/O or cancellation.
#[cfg(windows)]
unsafe impl Sync for OwnedHandle {}

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: self.0 is a valid owned handle that has not yet been closed.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Shared synchronous `Read`/`Write` adapter over a Windows Named Pipe [`OwnedHandle`].
#[cfg(windows)]
pub(crate) fn read_handle(handle: &OwnedHandle, buf: &mut [u8]) -> io::Result<usize> {
    let mut read = 0u32;
    // SAFETY: buf is valid writable memory; read is a valid out pointer; synchronous handle.
    unsafe { ReadFile(handle.0, Some(buf), Some(&raw mut read), None) }
        .map_err(io::Error::other)?;
    Ok(read as usize)
}

/// Shared synchronous write helper over a Windows Named Pipe [`OwnedHandle`].
#[cfg(windows)]
pub(crate) fn write_handle(handle: &OwnedHandle, buf: &[u8]) -> io::Result<usize> {
    let mut written = 0u32;
    // SAFETY: buf is valid readable memory; written is a valid out pointer; synchronous handle.
    unsafe { WriteFile(handle.0, Some(buf), Some(&raw mut written), None) }
        .map_err(io::Error::other)?;
    Ok(written as usize)
}

#[cfg(windows)]
impl Read for OwnedHandle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_handle(self, buf)
    }
}

#[cfg(windows)]
impl Write for OwnedHandle {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_handle(self, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Accepts only purely numeric SID strings like `S-1-5-21-...` so no SDDL syntax can be injected.
pub fn is_plain_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && s.len() <= 184
        && rest
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Extracts the user SID string from a Windows access token handle.
#[cfg(windows)]
pub fn token_user_sid(token: HANDLE) -> Option<String> {
    let mut len = 0u32;
    // SAFETY: first call probes the required buffer size with a null output pointer.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &raw mut len) };
    if len == 0 || len > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: buf is u64-aligned and holds at least `len` bytes.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &raw mut len,
        )
    }
    .ok()?;
    // SAFETY: GetTokenInformation succeeded, so buf begins with a valid TOKEN_USER struct.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let mut text = PWSTR::null();
    // SAFETY: user.User.Sid is a valid SID pointer backed by buf; text is a valid out pointer.
    unsafe { ConvertSidToStringSidW(user.User.Sid, &raw mut text) }.ok()?;
    // SAFETY: ConvertSidToStringSidW allocated text via LocalAlloc; LocalFree runs on drop.
    let text_mem = unsafe { Owned::new(HLOCAL(text.0.cast())) };
    // SAFETY: text is a valid NUL-terminated UTF-16 string allocated by Windows.
    let sid = unsafe { text.to_string() }.ok();
    drop(text_mem);
    sid.filter(|s| is_plain_sid(s))
}

/// Returns the SID string of the current Windows user.
#[cfg(windows)]
pub fn current_user_sid() -> Option<String> {
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that requires no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: process is a valid process handle and token is a valid out pointer.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) }.ok()?;
    let owned = OwnedHandle(token);
    token_user_sid(owned.0)
}

/// Builds a protected SDDL string granting full pipe access strictly to the current Windows user.
#[cfg(windows)]
pub fn current_user_pipe_sddl() -> Option<String> {
    let sid = current_user_sid()?;
    Some(format!("D:P(A;;GA;;;{sid})"))
}

/// Self-relative Windows security descriptor converted from an SDDL string, freed on drop.
#[cfg(windows)]
pub struct SecurityDescriptor(pub PSECURITY_DESCRIPTOR);

// SAFETY: a self-relative security descriptor is an immutable LocalAlloc buffer freed by LocalFree,
// which is safe to move across threads.
#[cfg(windows)]
unsafe impl Send for SecurityDescriptor {}

#[cfg(windows)]
impl SecurityDescriptor {
    /// Parses an SDDL string into a self-relative Windows security descriptor.
    pub fn from_sddl(sddl: &str) -> windows::core::Result<Self> {
        let wide_sddl = wide(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: wide_sddl is NUL-terminated; sd receives a LocalAlloc'd descriptor freed on drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide_sddl.as_ptr()),
                SDDL_REVISION_1,
                &raw mut sd,
                None,
            )
        }?;
        Ok(Self(sd))
    }
}

#[cfg(windows)]
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: self.0 was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// Holds a named Windows mutex guaranteeing only one `arke-syncd` instance runs per user session.
#[cfg(windows)]
pub struct InstanceGuard {
    _handle: OwnedHandle,
}

#[cfg(windows)]
impl InstanceGuard {
    /// Acquires the named mutex `name`, failing with [`io::ErrorKind::AlreadyExists`] if another
    /// instance already holds it.
    pub fn acquire(name: &str) -> io::Result<Self> {
        let wide_name = wide(name);
        // SAFETY: wide_name is NUL-terminated and valid for the CreateMutexW call.
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(wide_name.as_ptr())) }
            .map_err(io::Error::other)?;
        let owned = OwnedHandle(handle);
        // SAFETY: reading the thread's last Win32 error immediately after CreateMutexW.
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_ALREADY_EXISTS {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("arke-syncd instance already running ({name})"),
            ));
        }
        Ok(Self { _handle: owned })
    }
}
