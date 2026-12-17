//! IPC client used by `arke.exe` and CLI subcommands to talk to `arke-syncd`.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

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
