//! IPC client used by `arke.exe` and CLI subcommands to talk to `arke-syncd`.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use arke_remote::error::{RemoteError, RemoteResult};
use arke_remote::tg::{
    LogoutSummary, ManifestFlushResult, QueueStepOutcome, RemoteDriveState, SyncReport,
    TrashPurgeReport,
};
use arke_remote::tg_ffi::{DriveChannel, UploadProgressObserver, UserProfile};
use arke_remote::tg_store::{DriveNode, TrashEntry};

use crate::proto::{
    self, DaemonEvent, DaemonStatus, ErrorLogEntry, MassDeleteAlert, MassDeleteDecision, Reply,
    Request, ShellItemState, SyncFolderConfig, VERSION, check_version, read_reply, write_request,
};

#[cfg(windows)]
use crate::sec::OwnedHandle;
#[cfg(windows)]
use arke_core::wide;
#[cfg(windows)]
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_PIPE_BUSY, GENERIC_READ, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, FILE_WRITE_DATA, OPEN_EXISTING, ReadFile,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
#[cfg(windows)]
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
#[cfg(windows)]
use windows::Win32::System::Pipes::WaitNamedPipeW;
#[cfg(windows)]
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
#[cfg(windows)]
use windows::core::PCWSTR;

/// Default connect timeout used by clients talking to `arke-syncd`.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Returns the default IPC endpoint name (`ARKE_SYNCD_PIPE` override in debug builds).
pub fn default_endpoint() -> String {
    if cfg!(debug_assertions)
        && let Ok(custom) = std::env::var("ARKE_SYNCD_PIPE")
        && !custom.trim().is_empty()
    {
        return custom;
    }
    #[cfg(windows)]
    {
        proto::PIPE_NAME.to_owned()
    }
    #[cfg(not(windows))]
    {
        let dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_owned());
        format!("{dir}/{}", proto::SOCKET_NAME)
    }
}

#[cfg(windows)]
struct TimedPipeStream {
    pipe: OwnedHandle,
    event: OwnedHandle,
    deadline: Instant,
}

#[cfg(windows)]
impl TimedPipeStream {
    fn new(pipe: OwnedHandle, deadline: Instant) -> io::Result<Self> {
        // SAFETY: creating a private unnamed manual-reset event handle closed on drop.
        let event = unsafe { CreateEventW(None, true, false, None) }.map_err(io::Error::other)?;
        Ok(Self {
            pipe,
            event: OwnedHandle(event),
            deadline,
        })
    }

    /// Waits for an in-flight overlapped operation up to `self.deadline`, cancelling and draining
    /// kernel completion before returning on timeout or error.
    ///
    /// # Safety
    /// `overlapped` must point to a valid, pinned `OVERLAPPED` structure whose `hEvent` is
    /// `self.event.0` and whose associated I/O buffer remains live until this function returns.
    unsafe fn wait_overlapped(
        &self,
        overlapped: *mut OVERLAPPED,
        is_write: bool,
    ) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let wait_ms = if remaining.is_zero() {
            0
        } else {
            u32::try_from(remaining.as_millis().max(1)).unwrap_or(u32::MAX - 1)
        };
        // SAFETY: self.event is a valid Win32 event handle.
        let wait_res = unsafe { WaitForSingleObject(self.event.0, wait_ms) };
        if wait_res == WAIT_OBJECT_0 {
            let mut transferred = 0u32;
            // SAFETY: pipe and overlapped are valid; event is signaled so I/O has completed.
            let res = unsafe {
                GetOverlappedResult(self.pipe.0, overlapped, &raw mut transferred, false)
            };
            return match res {
                Ok(()) => Ok(transferred as usize),
                Err(err) => map_pipe_io_error(&err, is_write),
            };
        }
        // Cancel pending overlapped I/O and wait for completion BEFORE returning so the kernel
        // cannot write into `overlapped` or the caller's stack buffer after this function exits.
        // SAFETY: self.pipe is a valid overlapped handle and overlapped is still live on the stack.
        let _ = unsafe { CancelIoEx(self.pipe.0, Some(overlapped)) };
        let mut transferred = 0u32;
        // SAFETY: waits for kernel cancellation to finish while overlapped/buf remain pinned.
        let _ = unsafe { GetOverlappedResult(self.pipe.0, overlapped, &raw mut transferred, true) };
        if wait_res == WAIT_TIMEOUT {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "arke-syncd IPC request timed out",
            ))
        } else {
            Err(io::Error::other(format!(
                "WaitForSingleObject failed on IPC pipe (code {})",
                wait_res.0
            )))
        }
    }
}

#[cfg(windows)]
fn map_pipe_io_error(err: &windows::core::Error, is_write: bool) -> io::Result<usize> {
    let code = err.code();
    if code == ERROR_BROKEN_PIPE.to_hresult() || code == ERROR_NO_DATA.to_hresult() {
        if is_write {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("arke-syncd pipe closed during write: {err}"),
            ));
        }
        return Ok(0);
    }
    if !is_write && code == ERROR_HANDLE_EOF.to_hresult() {
        return Ok(0);
    }
    Err(io::Error::other(err.clone()))
}

#[cfg(windows)]
impl Read for TimedPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "arke-syncd IPC deadline exceeded",
            ));
        }
        // SAFETY: self.event is a valid manual-reset event handle.
        unsafe { ResetEvent(self.event.0) }.map_err(io::Error::other)?;
        let mut overlapped = OVERLAPPED {
            hEvent: self.event.0,
            ..Default::default()
        };
        let ov_ptr = &raw mut overlapped;
        // SAFETY: pipe was opened with FILE_FLAG_OVERLAPPED; buf and overlapped stay live until
        // GetOverlappedResult completes or cancels cleanly.
        let res = unsafe { ReadFile(self.pipe.0, Some(buf), None, Some(ov_ptr)) };
        match res {
            Ok(()) => {
                let mut transferred = 0u32;
                // SAFETY: immediate completion; read exact transferred byte count.
                unsafe { GetOverlappedResult(self.pipe.0, ov_ptr, &raw mut transferred, false) }
                    .map_err(io::Error::other)?;
                Ok(transferred as usize)
            }
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: ov_ptr points to our pinned stack OVERLAPPED with hEvent = self.event.0.
                unsafe { self.wait_overlapped(ov_ptr, false) }
            }
            Err(err) => map_pipe_io_error(&err, false),
        }
    }
}

#[cfg(windows)]
impl Write for TimedPipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "arke-syncd IPC deadline exceeded",
            ));
        }
        // SAFETY: self.event is a valid manual-reset event handle.
        unsafe { ResetEvent(self.event.0) }.map_err(io::Error::other)?;
        let mut overlapped = OVERLAPPED {
            hEvent: self.event.0,
            ..Default::default()
        };
        let ov_ptr = &raw mut overlapped;
        // SAFETY: pipe was opened with FILE_FLAG_OVERLAPPED; buf and overlapped stay live until
        // GetOverlappedResult completes or cancels cleanly.
        let res = unsafe { WriteFile(self.pipe.0, Some(buf), None, Some(ov_ptr)) };
        match res {
            Ok(()) => {
                let mut transferred = 0u32;
                // SAFETY: immediate completion; read exact transferred byte count.
                unsafe { GetOverlappedResult(self.pipe.0, ov_ptr, &raw mut transferred, false) }
                    .map_err(io::Error::other)?;
                Ok(transferred as usize)
            }
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: ov_ptr points to our pinned stack OVERLAPPED with hEvent = self.event.0.
                unsafe { self.wait_overlapped(ov_ptr, true) }
            }
            Err(err) => map_pipe_io_error(&err, true),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
enum Stream {
    Blocking(OwnedHandle),
    Timed(TimedPipeStream),
}

#[cfg(windows)]
impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Blocking(h) => h.read(buf),
            Self::Timed(t) => t.read(buf),
        }
    }
}

#[cfg(windows)]
impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Blocking(h) => h.write(buf),
            Self::Timed(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Blocking(h) => h.flush(),
            Self::Timed(t) => t.flush(),
        }
    }
}

#[cfg(not(windows))]
type Stream = std::os::unix::net::UnixStream;

#[cfg(windows)]
fn open_stream(pipe_name: &str, timeout: Duration) -> io::Result<Stream> {
    let wide_name = wide(pipe_name);
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: wide_name is NUL-terminated; requests read/write data with identification-only SQOS.
        let res = unsafe {
            CreateFileW(
                PCWSTR(wide_name.as_ptr()),
                GENERIC_READ.0 | FILE_WRITE_DATA.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };
        match res {
            Ok(handle) => return Ok(Stream::Blocking(OwnedHandle(handle))),
            Err(err) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        format!("could not connect to arke-syncd at {pipe_name}: {err}"),
                    ));
                }
                if err.code() == ERROR_PIPE_BUSY.to_hresult() {
                    let wait_ms = u32::try_from(remaining.as_millis().min(200)).unwrap_or(200);
                    // SAFETY: wide_name is NUL-terminated and valid for WaitNamedPipeW.
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(wide_name.as_ptr()), wait_ms) };
                } else if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() {
                    std::thread::sleep(Duration::from_millis(20).min(remaining));
                } else {
                    return Err(io::Error::other(err));
                }
            }
        }
    }
}

/// Fast-fail non-blocking connect for latency-sensitive callers (such as the Windows File Explorer
/// Shell Extension): fails immediately when the pipe does not exist (`ERROR_FILE_NOT_FOUND`) and
/// bounds both connect waits and every subsequent read/write by `io_timeout`.
#[cfg(windows)]
fn open_stream_fast(pipe_name: &str, io_timeout: Duration) -> io::Result<Stream> {
    let wide_name = wide(pipe_name);
    let deadline = Instant::now() + io_timeout;
    loop {
        // SAFETY: wide_name is NUL-terminated; FILE_FLAG_OVERLAPPED enables bounded I/O timeouts.
        let res = unsafe {
            CreateFileW(
                PCWSTR(wide_name.as_ptr()),
                GENERIC_READ.0 | FILE_WRITE_DATA.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };
        match res {
            Ok(handle) => {
                return Ok(Stream::Timed(TimedPipeStream::new(
                    OwnedHandle(handle),
                    deadline,
                )?));
            }
            Err(err) => {
                if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        format!("arke-syncd is not running at {pipe_name}"),
                    ));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("timed out connecting to arke-syncd at {pipe_name}: {err}"),
                    ));
                }
                if err.code() == ERROR_PIPE_BUSY.to_hresult() {
                    let wait_ms = u32::try_from(remaining.as_millis().clamp(1, 25)).unwrap_or(25);
                    // SAFETY: wide_name is NUL-terminated and valid for WaitNamedPipeW.
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(wide_name.as_ptr()), wait_ms) };
                } else {
                    return Err(io::Error::other(err));
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn open_stream(socket_path: &str, timeout: Duration) -> io::Result<Stream> {
    let deadline = Instant::now() + timeout;
    loop {
        match std::os::unix::net::UnixStream::connect(socket_path) {
            Ok(sock) => return Ok(sock),
            Err(err) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(20).min(remaining));
            }
        }
    }
}

#[cfg(not(windows))]
fn open_stream_fast(socket_path: &str, io_timeout: Duration) -> io::Result<Stream> {
    let sock = std::os::unix::net::UnixStream::connect(socket_path)?;
    sock.set_read_timeout(Some(io_timeout))?;
    sock.set_write_timeout(Some(io_timeout))?;
    Ok(sock)
}

/// Authenticated IPC client connected to a running `arke-syncd` instance.
pub struct SyncClient {
    stream: Stream,
}

impl SyncClient {
    /// Connects to the default `arke-syncd` endpoint and completes the [`Request::Hello`] handshake.
    pub fn connect_default(timeout: Duration) -> io::Result<Self> {
        Self::connect(&default_endpoint(), timeout)
    }

    /// Connects to `endpoint` and completes the [`Request::Hello`] handshake using [`VERSION`].
    pub fn connect(endpoint: &str, timeout: Duration) -> io::Result<Self> {
        Self::connect_with_version(endpoint, VERSION, timeout)
    }

    /// Fast-timeout connection to the default endpoint for Windows Explorer Shell Extension calls:
    /// fails immediately when `arke-syncd` is stopped and bounds every IPC read/write by
    /// `io_timeout`.
    pub fn connect_default_fast(io_timeout: Duration) -> io::Result<Self> {
        Self::connect_fast(&default_endpoint(), io_timeout)
    }

    /// Fast-timeout connection to `endpoint` with bounded read/write I/O timeouts.
    pub fn connect_fast(endpoint: &str, io_timeout: Duration) -> io::Result<Self> {
        let stream = open_stream_fast(endpoint, io_timeout)?;
        Self::handshake(stream, VERSION)
    }

    /// Connects using an explicit protocol `version` (used to verify version-mismatch rejection).
    pub fn connect_with_version(
        endpoint: &str,
        version: u32,
        timeout: Duration,
    ) -> io::Result<Self> {
        let stream = open_stream(endpoint, timeout)?;
        Self::handshake(stream, version)
    }

    fn handshake(mut stream: Stream, version: u32) -> io::Result<Self> {
        write_request(&mut stream, &Request::Hello { version })?;
        match read_reply(&mut stream)? {
            Reply::Hello { version: server } => {
                check_version(server)?;
                if server != version {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("protocol version mismatch: client={version}, server={server}"),
                    ));
                }
                Ok(Self { stream })
            }
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected handshake reply: {other:?}"),
            )),
        }
    }

    /// Queries the daemon's current [`DaemonStatus`] snapshot.
    pub fn status(&mut self) -> io::Result<DaemonStatus> {
        write_request(&mut self.stream, &Request::Status)?;
        match read_reply(&mut self.stream)? {
            Reply::Status(status) => Ok(status),
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply to Status: {other:?}"),
            )),
        }
    }

    /// Globally pauses background `Upload Queue` draining and remote sync ticks.
    pub fn pause(&mut self) -> io::Result<()> {
        self.send_ack(Request::Pause)
    }

    /// Globally resumes background `Upload Queue` draining and remote sync ticks.
    pub fn resume(&mut self) -> io::Result<()> {
        self.send_ack(Request::Resume)
    }

    /// Updates and persists the ARC Drive `Content Cache` maximum disk budget in bytes.
    pub fn set_cache_budget(&mut self, max_bytes: u64) -> io::Result<()> {
        self.send_ack(Request::SetCacheBudget { max_bytes })
    }

    /// Downloads and pins `drive_path` in the `Content Cache` (`Pin to device`).
    pub fn pin_to_device(&mut self, drive_path: impl Into<String>) -> io::Result<()> {
        self.send_ack(Request::PinToDevice {
            drive_path: drive_path.into(),
        })
    }

    /// Evicts `drive_path` from the local `Content Cache` (`Free up space`).
    pub fn free_up_space(&mut self, drive_path: impl Into<String>) -> io::Result<()> {
        self.send_ack(Request::FreeUpSpace {
            drive_path: drive_path.into(),
        })
    }

    /// Mounts or cleanly remounts the ARC Drive virtual volume on `letter` (or auto-selects when `None`).
    pub fn set_drive_letter(&mut self, letter: Option<char>) -> io::Result<()> {
        self.send_ack(Request::SetDriveLetter { letter })
    }

    /// Cleanly unmounts the ARC Drive virtual volume without touching cloud data.
    pub fn unmount_drive(&mut self) -> io::Result<()> {
        self.send_ack(Request::UnmountDrive)
    }

    /// Queries structured daemon Error Log entries (newest-first).
    pub fn error_logs(&mut self) -> io::Result<Vec<ErrorLogEntry>> {
        write_request(&mut self.stream, &Request::ErrorLogs)?;
        match read_reply(&mut self.stream)? {
            Reply::ErrorLogs(entries) => Ok(entries),
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply to ErrorLogs: {other:?}"),
            )),
        }
    }

    /// Clears a single Error Log entry by `id`, or all entries when `id` is `None`.
    pub fn clear_error_log(&mut self, id: Option<u64>) -> io::Result<()> {
        self.send_ack(Request::ClearErrorLog { id })
    }

    /// Retries or resolves an actionable Error Log entry by `id`.
    pub fn retry_error_log(&mut self, id: u64) -> io::Result<()> {
        self.send_ack(Request::RetryErrorLog { id })
    }

    /// Queries configured selective local sync folders and global Settings exclusion patterns.
    pub fn sync_folders(&mut self) -> io::Result<(Vec<SyncFolderConfig>, Vec<String>)> {
        write_request(&mut self.stream, &Request::SyncFolders)?;
        match read_reply(&mut self.stream)? {
            Reply::SyncFolders {
                folders,
                exclude_patterns,
            } => Ok((folders, exclude_patterns)),
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply to SyncFolders: {other:?}"),
            )),
        }
    }

    /// Replaces configured selective local sync folders and global Settings exclusion patterns.
    pub fn set_sync_folders(
        &mut self,
        folders: Vec<SyncFolderConfig>,
        exclude_patterns: Vec<String>,
    ) -> io::Result<()> {
        self.send_ack(Request::SetSyncFolders {
            folders,
            exclude_patterns,
        })
    }

    /// Queries pending mass-delete confirmation alerts awaiting user approval or rejection.
    pub fn mass_delete_alerts(&mut self) -> io::Result<Vec<MassDeleteAlert>> {
        write_request(&mut self.stream, &Request::MassDeleteAlerts)?;
        match read_reply(&mut self.stream)? {
            Reply::MassDeleteAlerts(alerts) => Ok(alerts),
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply to MassDeleteAlerts: {other:?}"),
            )),
        }
    }

    /// Explicitly approves or rejects/restores a pending mass-delete confirmation alert.
    pub fn resolve_mass_delete(
        &mut self,
        alert_id: u64,
        decision: MassDeleteDecision,
    ) -> io::Result<()> {
        self.send_ack(Request::ResolveMassDelete { alert_id, decision })
    }

    /// Queries the live sync overlay badge and context-menu capabilities for `path`.
    pub fn query_shell_state(&mut self, path: impl Into<String>) -> io::Result<ShellItemState> {
        write_request(
            &mut self.stream,
            &Request::QueryShellState { path: path.into() },
        )?;
        match read_reply(&mut self.stream)? {
            Reply::ShellState(state) => Ok(state),
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply to QueryShellState: {other:?}"),
            )),
        }
    }

    /// Atomically registers an unsynced local Windows folder for two-way sync with ARC Drive.
    pub fn register_sync_folder(
        &mut self,
        local_path: impl Into<String>,
        remote_path: Option<String>,
    ) -> io::Result<()> {
        self.send_ack(Request::RegisterSyncFolder {
            local_path: local_path.into(),
            remote_path,
        })
    }

    /// Requests a graceful shutdown of `arke-syncd`.
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.send_ack(Request::Shutdown)
    }

    /// Upgrades this connection into a live [`Subscription`] stream of [`DaemonEvent`]s.
    pub fn subscribe(mut self) -> io::Result<Subscription> {
        write_request(&mut self.stream, &Request::Subscribe)?;
        Ok(Subscription {
            stream: self.stream,
        })
    }

    /// Asks `arke-syncd` to load or reload `tdjson.dll` (optionally from `tdlib_dir`).
    pub fn tg_reload_tdlib(&mut self, tdlib_dir: Option<&str>) -> RemoteResult<()> {
        self.send_tg_ack(Request::TgReloadTdlib {
            tdlib_dir: tdlib_dir.map(str::to_owned),
        })
    }

    /// Fetches the current [`RemoteDriveState`] snapshot from `arke-syncd`.
    pub fn tg_remote_state(&mut self) -> RemoteResult<RemoteDriveState> {
        self.send_tg_rpc(Request::TgRemoteState, |reply| match reply {
            Reply::TgDriveState(state) => ReplyExtract::Match(state),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Initializes TDLib parameters on `arke-syncd` and returns updated [`RemoteDriveState`].
    pub fn tg_init_tdlib(&mut self) -> RemoteResult<RemoteDriveState> {
        self.send_tg_rpc(Request::TgInitTdlib, |reply| match reply {
            Reply::TgDriveState(state) => ReplyExtract::Match(state),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Refreshes authorization state on `arke-syncd`.
    pub fn tg_refresh_auth_state(&mut self) -> RemoteResult<RemoteDriveState> {
        self.send_tg_rpc(Request::TgRefreshAuthState, |reply| match reply {
            Reply::TgDriveState(state) => ReplyExtract::Match(state),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Submits phone number for Telegram OTP login via `arke-syncd`.
    pub fn tg_submit_phone_number(&mut self, phone_number: &str) -> RemoteResult<RemoteDriveState> {
        self.send_tg_rpc(
            Request::TgSubmitPhoneNumber {
                phone_number: phone_number.to_owned(),
            },
            |reply| match reply {
                Reply::TgDriveState(state) => ReplyExtract::Match(state),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Submits OTP verification code via `arke-syncd`.
    pub fn tg_submit_auth_code(&mut self, code: &str) -> RemoteResult<RemoteDriveState> {
        self.send_tg_rpc(
            Request::TgSubmitAuthCode {
                code: code.to_owned(),
            },
            |reply| match reply {
                Reply::TgDriveState(state) => ReplyExtract::Match(state),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Submits 2FA cloud password via `arke-syncd`.
    pub fn tg_submit_2fa_password(&mut self, password: &str) -> RemoteResult<RemoteDriveState> {
        self.send_tg_rpc(
            Request::TgSubmit2faPassword {
                password: password.to_owned(),
            },
            |reply| match reply {
                Reply::TgDriveState(state) => ReplyExtract::Match(state),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Initiates QR code login and returns the `tg://login?token=...` URI.
    pub fn tg_request_qr_login(&mut self) -> RemoteResult<String> {
        self.send_tg_rpc(Request::TgRequestQrLogin, |reply| match reply {
            Reply::TgQrLink(link) => ReplyExtract::Match(link),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Polls incoming TDLib updates for QR login confirmation.
    pub fn tg_poll_auth_state(&mut self, timeout_ms: u64) -> RemoteResult<RemoteDriveState> {
        self.send_tg_rpc(
            Request::TgPollAuthState { timeout_ms },
            |reply| match reply {
                Reply::TgDriveState(state) => ReplyExtract::Match(state),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Fetches authenticated user profile (`getMe`) from `arke-syncd`.
    pub fn tg_refresh_profile(&mut self) -> RemoteResult<UserProfile> {
        self.send_tg_rpc(Request::TgRefreshProfile, |reply| match reply {
            Reply::TgProfile(profile) => ReplyExtract::Match(profile),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Logs out of TDLib and wipes the per-account directory on `arke-syncd`.
    pub fn tg_logout(&mut self, force: bool) -> RemoteResult<LogoutSummary> {
        self.send_tg_rpc(Request::TgLogout { force }, |reply| match reply {
            Reply::TgLogoutSummary(summary) => ReplyExtract::Match(summary),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Notifies `arke-syncd` of an explicit online/offline connectivity change.
    pub fn tg_set_online(&mut self, online: bool) -> RemoteResult<()> {
        self.send_tg_ack(Request::TgSetOnline { online })
    }

    /// Ensures the private `ARC Drive` channel exists or is discovered.
    pub fn tg_ensure_drive_channel(&mut self) -> RemoteResult<DriveChannel> {
        self.send_tg_rpc(Request::TgEnsureDriveChannel, |reply| match reply {
            Reply::TgChannel(ch) => ReplyExtract::Match(ch),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Synchronizes SQLite Metadata Cache with the pinned Telegram Manifest / history.
    pub fn tg_sync(&mut self, now_ms: i64) -> RemoteResult<SyncReport> {
        self.send_tg_rpc(Request::TgSync { now_ms }, |reply| match reply {
            Reply::TgSyncReport(report) => ReplyExtract::Match(report),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Scans Drive Channel history for unmanaged files into virtual `/Inbox`.
    pub fn tg_sync_inbox(&mut self, now_ms: i64) -> RemoteResult<usize> {
        self.send_tg_rpc(Request::TgSyncInbox { now_ms }, |reply| match reply {
            Reply::TgCount(n) => ReplyExtract::Match(n),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Reconciles a missing Telegram message entry from local metadata.
    pub fn tg_reconcile_missing_message(
        &mut self,
        drive_path: &str,
        now_ms: i64,
    ) -> RemoteResult<bool> {
        self.send_tg_rpc(
            Request::TgReconcileMissingMessage {
                drive_path: drive_path.to_owned(),
                now_ms,
            },
            |reply| match reply {
                Reply::TgBool(removed) => ReplyExtract::Match(removed),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Flushes dirty Manifest changes if throttle thresholds are met.
    pub fn tg_maybe_flush_manifest(
        &mut self,
        now_ms: i64,
    ) -> RemoteResult<Option<ManifestFlushResult>> {
        self.send_tg_rpc(
            Request::TgMaybeFlushManifest { now_ms },
            |reply| match reply {
                Reply::TgMaybeManifestFlush(res) => ReplyExtract::Match(res),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Immediately commits and pins local Manifest changes to Telegram.
    pub fn tg_flush_manifest_now(&mut self, now_ms: i64) -> RemoteResult<ManifestFlushResult> {
        self.send_tg_rpc(
            Request::TgFlushManifestNow { now_ms },
            |reply| match reply {
                Reply::TgManifestFlush(res) => ReplyExtract::Match(res),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Fetches thumbnail bytes for `drive_path`.
    pub fn tg_thumbnail(&mut self, drive_path: &str) -> RemoteResult<Option<Vec<u8>>> {
        self.send_tg_rpc(
            Request::TgThumbnail {
                drive_path: drive_path.to_owned(),
            },
            |reply| match reply {
                Reply::TgThumbnail(bytes) => ReplyExtract::Match(bytes),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Downloads `drive_path` into Content Cache up to `max` bytes and returns its path.
    pub fn tg_fetch_to_cache(
        &mut self,
        drive_path: &str,
        max: u64,
    ) -> RemoteResult<std::path::PathBuf> {
        self.send_tg_rpc(
            Request::TgFetchToCache {
                drive_path: drive_path.to_owned(),
                max,
            },
            |reply| match reply {
                Reply::TgPath(path) => ReplyExtract::Match(std::path::PathBuf::from(path)),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Creates a folder in metadata and flushes the Manifest.
    pub fn tg_mkdir(&mut self, drive_path: &str, now_ms: i64) -> RemoteResult<()> {
        self.send_tg_ack(Request::TgMkdir {
            drive_path: drive_path.to_owned(),
            now_ms,
        })
    }

    /// Renames or moves a file or folder subtree and flushes the Manifest.
    pub fn tg_rename(&mut self, from_path: &str, to_path: &str, now_ms: i64) -> RemoteResult<()> {
        self.send_tg_ack(Request::TgRename {
            from_path: from_path.to_owned(),
            to_path: to_path.to_owned(),
            now_ms,
        })
    }

    /// Soft-deletes a path into virtual Trash and flushes the Manifest.
    pub fn tg_move_to_trash(
        &mut self,
        drive_path: &str,
        now_ms: i64,
    ) -> RemoteResult<Vec<TrashEntry>> {
        self.send_tg_rpc(
            Request::TgMoveToTrash {
                drive_path: drive_path.to_owned(),
                now_ms,
            },
            |reply| match reply {
                Reply::TgTrashList(list) => ReplyExtract::Match(list),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Restores a Trash entry and flushes the Manifest.
    pub fn tg_restore_from_trash(
        &mut self,
        trash_id: &str,
        target_path_override: Option<&str>,
        now_ms: i64,
    ) -> RemoteResult<DriveNode> {
        self.send_tg_rpc(
            Request::TgRestoreFromTrash {
                trash_id: trash_id.to_owned(),
                target_path_override: target_path_override.map(str::to_owned),
                now_ms,
            },
            |reply| match reply {
                Reply::TgDriveNode(node) => ReplyExtract::Match(node),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Permanently deletes a single Trash entry (ref-counted Telegram deletion).
    pub fn tg_permanently_delete_trash_entry(
        &mut self,
        trash_id: &str,
        now_ms: i64,
    ) -> RemoteResult<Vec<i64>> {
        self.send_tg_rpc(
            Request::TgPermanentlyDeleteTrashEntry {
                trash_id: trash_id.to_owned(),
                now_ms,
            },
            |reply| match reply {
                Reply::TgDeletedIds(ids) => ReplyExtract::Match(ids),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Empties virtual Trash (ref-counted Telegram deletion).
    pub fn tg_empty_trash(&mut self, now_ms: i64) -> RemoteResult<Vec<i64>> {
        self.send_tg_rpc(Request::TgEmptyTrash { now_ms }, |reply| match reply {
            Reply::TgDeletedIds(ids) => ReplyExtract::Match(ids),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    /// Purges expired Trash entries older than `retention_ms`.
    pub fn tg_purge_expired_trash(
        &mut self,
        now_ms: i64,
        retention_ms: i64,
    ) -> RemoteResult<TrashPurgeReport> {
        self.send_tg_rpc(
            Request::TgPurgeExpiredTrash {
                now_ms,
                retention_ms,
            },
            |reply| match reply {
                Reply::TgTrashPurge(report) => ReplyExtract::Match(report),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Permanently deletes an active path bypassing Trash.
    pub fn tg_permanent_delete(&mut self, drive_path: &str, now_ms: i64) -> RemoteResult<Vec<i64>> {
        self.send_tg_rpc(
            Request::TgPermanentDelete {
                drive_path: drive_path.to_owned(),
                now_ms,
            },
            |reply| match reply {
                Reply::TgDeletedIds(ids) => ReplyExtract::Match(ids),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    /// Marks whether the UI owns an active foreground upload batch.
    pub fn tg_set_foreground_upload(&mut self, active: bool) -> RemoteResult<()> {
        self.send_tg_ack(Request::TgSetForegroundUpload { active })
    }

    /// Cancels an active streamed upload job on `arke-syncd`.
    pub fn tg_cancel_upload(&mut self, job_id: i64) -> RemoteResult<()> {
        self.send_tg_ack(Request::TgCancelUpload { job_id })
    }

    /// Processes a single queued upload job immediately while streaming byte progress updates.
    pub fn tg_process_upload_job(
        &mut self,
        job_id: i64,
        observer: Option<&dyn UploadProgressObserver>,
        on_cancel_signal: impl Fn(),
    ) -> RemoteResult<QueueStepOutcome> {
        write_request(&mut self.stream, &Request::TgProcessUploadJob { job_id })?;
        let mut cancel_notified = false;
        loop {
            match read_reply(&mut self.stream)? {
                Reply::TgUploadProgress { uploaded, total } => {
                    if let Some(obs) = observer {
                        obs.on_progress(uploaded, total);
                        if !cancel_notified && obs.is_cancelled() {
                            cancel_notified = true;
                            on_cancel_signal();
                        }
                    }
                }
                Reply::TgQueueStep(outcome) => return Ok(outcome),
                Reply::RemoteError(err) => return Err(err.into()),
                Reply::Error(msg) => return Err(RemoteError::Server(msg)),
                other => {
                    return Err(RemoteError::Server(format!(
                        "unexpected reply to TgProcessUploadJob: {other:?}"
                    )));
                }
            }
        }
    }

    /// Processes the next eligible upload job from the queue.
    pub fn tg_process_upload_queue_once(&mut self, now_ms: i64) -> RemoteResult<QueueStepOutcome> {
        self.send_tg_rpc(
            Request::TgProcessUploadQueueOnce { now_ms },
            |reply| match reply {
                Reply::TgQueueStep(outcome) => ReplyExtract::Match(outcome),
                other => ReplyExtract::Unexpected(Box::new(other)),
            },
        )
    }

    fn send_tg_ack(&mut self, req: Request) -> RemoteResult<()> {
        self.send_tg_rpc(req, |reply| match reply {
            Reply::Ack => ReplyExtract::Match(()),
            other => ReplyExtract::Unexpected(Box::new(other)),
        })
    }

    fn send_tg_rpc<T>(
        &mut self,
        req: Request,
        extract: impl FnOnce(Reply) -> ReplyExtract<T>,
    ) -> RemoteResult<T> {
        let label = format!("{req:?}");
        write_request(&mut self.stream, &req)?;
        match read_reply(&mut self.stream)? {
            Reply::RemoteError(err) => Err(err.into()),
            Reply::Error(msg) => Err(RemoteError::Server(msg)),
            other => match extract(other) {
                ReplyExtract::Match(val) => Ok(val),
                ReplyExtract::Unexpected(unexpected) => Err(RemoteError::Server(format!(
                    "unexpected reply to {label}: {unexpected:?}"
                ))),
            },
        }
    }

    fn send_ack(&mut self, req: Request) -> io::Result<()> {
        write_request(&mut self.stream, &req)?;
        match read_reply(&mut self.stream)? {
            Reply::Ack => Ok(()),
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply to {req:?}: {other:?}"),
            )),
        }
    }
}

enum ReplyExtract<T> {
    Match(T),
    Unexpected(Box<Reply>),
}

/// One message received on a live [`Subscription`] stream.
#[expect(
    clippy::large_enum_variant,
    reason = "Event carries the live DaemonEvent payload; Ping is an occasional idle keepalive"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionMessage {
    /// A live daemon event.
    Event(DaemonEvent),
    /// Periodic keepalive emitted when idle so subscribers can poll cancellation flags promptly.
    Ping,
}

/// Streaming client handle receiving live [`DaemonEvent`] notifications from `arke-syncd`.
pub struct Subscription {
    stream: Stream,
}

impl Subscription {
    /// Reads the next message on the stream, surfacing [`SubscriptionMessage::Ping`] so callers
    /// can check local shutdown/detach flags without blocking indefinitely while idle.
    pub fn next_message(&mut self) -> io::Result<SubscriptionMessage> {
        match read_reply(&mut self.stream)? {
            Reply::Event(event) => Ok(SubscriptionMessage::Event(event)),
            Reply::Ping => Ok(SubscriptionMessage::Ping),
            Reply::Error(msg) => Err(io::Error::other(msg)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply on Subscribe stream: {other:?}"),
            )),
        }
    }

    /// Blocks until the next [`DaemonEvent`] arrives (skipping periodic [`Reply::Ping`] keepalives).
    pub fn next_event(&mut self) -> io::Result<DaemonEvent> {
        loop {
            match self.next_message()? {
                SubscriptionMessage::Event(event) => return Ok(event),
                SubscriptionMessage::Ping => {}
            }
        }
    }
}
