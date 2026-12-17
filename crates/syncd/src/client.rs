//! IPC client used by `arke.exe` and CLI subcommands to talk to `arke-syncd`.

use std::io;
use std::time::{Duration, Instant};

use crate::proto::{
    self, DaemonEvent, DaemonStatus, ErrorLogEntry, MassDeleteAlert, MassDeleteDecision, Reply,
    Request, SyncFolderConfig, VERSION, check_version, read_reply, write_request,
};

#[cfg(windows)]
use crate::sec::OwnedHandle;
#[cfg(windows)]
use arke_core::wide;
#[cfg(windows)]
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, GENERIC_READ};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_MODE, FILE_WRITE_DATA, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
#[cfg(windows)]
use windows::Win32::System::Pipes::WaitNamedPipeW;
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
type Stream = OwnedHandle;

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
            Ok(handle) => return Ok(OwnedHandle(handle)),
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

    /// Connects using an explicit protocol `version` (used to verify version-mismatch rejection).
    pub fn connect_with_version(
        endpoint: &str,
        version: u32,
        timeout: Duration,
    ) -> io::Result<Self> {
        let mut stream = open_stream(endpoint, timeout)?;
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
