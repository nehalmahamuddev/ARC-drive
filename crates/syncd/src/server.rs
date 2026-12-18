//! IPC Named Pipe (Windows) / Unix socket server for `arke-syncd`.
//!
//! Restricts connections strictly to the current Windows user SID (`D:P(A;;GA;;;{sid})`), rejects
//! remote clients (`PIPE_REJECT_REMOTE_CLIENTS`), and claims the first pipe instance with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` so another process cannot squat on the endpoint.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::daemon::SyncDaemon;
use crate::proto::{DaemonEvent, Reply, Request, VERSION, read_request, write_reply};

#[cfg(windows)]
use crate::sec::{
    OwnedHandle, SecurityDescriptor, current_user_pipe_sddl, current_user_sid, read_handle,
    token_user_sid, write_handle,
};
#[cfg(windows)]
use arke_core::wide;
#[cfg(windows)]
use windows::Win32::Foundation::{ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows::Win32::Security::{RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ,
    FILE_SHARE_MODE, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
#[cfg(windows)]
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
};
#[cfg(windows)]
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
#[cfg(windows)]
use windows::core::PCWSTR;

/// Maximum concurrent IPC client connections (`arke.exe`, tray UI, shell extension, CLI).
const MAX_CLIENTS: usize = 32;
/// Buffer size for Named Pipe I/O.
#[cfg(windows)]
const PIPE_BUF_BYTES: u32 = 64 * 1024;
/// Keepalive ping interval on idle `Subscribe` streams (also detects disconnected clients promptly).
const SUBSCRIBE_PING_INTERVAL: Duration = Duration::from_millis(250);
/// Maximum time a remote `Shutdown` command waits for the final `Manifest` flush.
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(15);

/// IPC server exposing [`SyncDaemon`] over a local authenticated pipe/socket.
pub struct IpcServer {
    daemon: Arc<SyncDaemon>,
    endpoint: String,
    stopped: AtomicBool,
    active_clients: AtomicUsize,
}

impl IpcServer {
    /// Creates an IPC server bound to `endpoint` serving `daemon`.
    pub fn new(daemon: Arc<SyncDaemon>, endpoint: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            daemon,
            endpoint: endpoint.into(),
            stopped: AtomicBool::new(false),
            active_clients: AtomicUsize::new(0),
        })
    }

    /// Returns the endpoint path / Named Pipe name this server listens on.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns `true` once [`Self::stop`] has been called.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Signals the accept loop to exit and wakes it so [`Self::run`] returns promptly.
    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.wake_accept_loop();
    }

    /// Binds the initial pipe/socket synchronously and spawns the accept loop on a background
    /// thread so callers can connect immediately upon `Ok(...)`.
    pub fn spawn_run(self: &Arc<Self>) -> io::Result<JoinHandle<()>> {
        let listener = self.bind_initial()?;
        let server = Arc::clone(self);
        std::thread::Builder::new()
            .name("arke-syncd-ipc".to_owned())
            .spawn(move || {
                if let Err(err) = server.accept_loop(listener) {
                    log::warn!("arke-syncd IPC accept loop ended with error: {err}");
                }
            })
    }

    /// Binds the endpoint and serves clients on the current thread until [`Self::stop`].
    pub fn run(self: &Arc<Self>) -> io::Result<()> {
        let listener = self.bind_initial()?;
        self.accept_loop(listener)
    }

    fn handle_stream<S: ClientStream>(self: &Arc<Self>, stream: &mut S) -> io::Result<()> {
        let hello = read_request(stream)?;
        stream.verify_peer()?;

        write_reply(stream, &Reply::Hello { version: VERSION })?;
        match hello {
            Request::Hello { version } if version == VERSION => {}
            _ => return Ok(()),
        }

        loop {
            if self.is_stopped() {
                return Ok(());
            }
            let req = match read_request(stream) {
                Ok(req) => req,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(());
                }
                Err(err) => return Err(err),
            };

            if self.dispatch_request(stream, req)? {
                return Ok(());
            }
        }
    }

    /// Handles one post-handshake [`Request`]; returns `Ok(true)` when the connection should end.
    fn dispatch_request<S: ClientStream>(
        self: &Arc<Self>,
        stream: &mut S,
        req: Request,
    ) -> io::Result<bool> {
        match req {
            Request::Hello { .. } => {
                write_reply(stream, &Reply::Error("duplicate Hello".to_owned()))?;
            }
            Request::Shutdown => {
                write_reply(stream, &Reply::Ack)?;
                self.daemon.shutdown(SHUTDOWN_FLUSH_TIMEOUT);
                self.stop();
                return Ok(true);
            }
            Request::Subscribe => {
                self.serve_subscription(stream)?;
                return Ok(true);
            }
            Request::TgProcessUploadJob { job_id } => {
                self.serve_upload_job(stream, job_id)?;
            }
            other => {
                let reply = self.handle_unary_request(other);
                write_reply(stream, &reply)?;
            }
        }
        Ok(false)
    }

    fn handle_unary_request(&self, req: Request) -> Reply {
        match req {
            Request::Status => Reply::Status(self.daemon.status()),
            Request::Pause => {
                self.daemon.pause();
                Reply::Ack
            }
            Request::Resume => {
                self.daemon.resume();
                Reply::Ack
            }
            Request::SetCacheBudget { max_bytes } => {
                ack_or_error(self.daemon.set_cache_budget(max_bytes))
            }
            Request::PinToDevice { drive_path } => {
                ack_or_error(self.daemon.pin_to_device(&drive_path))
            }
            Request::FreeUpSpace { drive_path } => {
                ack_or_error(self.daemon.free_up_space(&drive_path))
            }
            Request::SetDriveLetter { letter } => {
                ack_or_error(self.daemon.set_drive_letter(letter))
            }
            Request::UnmountDrive => ack_or_error(self.daemon.unmount_drive()),
            Request::ErrorLogs => Reply::ErrorLogs(self.daemon.error_logs()),
            Request::ClearErrorLog { id } => {
                self.daemon.clear_error_log(id);
                Reply::Ack
            }
            Request::RetryErrorLog { id } => ack_or_error(self.daemon.retry_error_log(id)),
            Request::SyncFolders => {
                let (folders, exclude_patterns) = self.daemon.sync_folders();
                Reply::SyncFolders {
                    folders,
                    exclude_patterns,
                }
            }
            Request::SetSyncFolders {
                folders,
                exclude_patterns,
            } => ack_or_error(self.daemon.set_sync_folders(folders, exclude_patterns)),
            Request::MassDeleteAlerts => Reply::MassDeleteAlerts(self.daemon.mass_delete_alerts()),
            Request::ResolveMassDelete { alert_id, decision } => {
                ack_or_error(self.daemon.resolve_mass_delete(alert_id, decision))
            }
            Request::QueryShellState { path } => {
                Reply::ShellState(self.daemon.query_shell_state(&path))
            }
            Request::RegisterSyncFolder {
                local_path,
                remote_path,
            } => ack_or_error(
                self.daemon
                    .register_sync_folder(&local_path, remote_path.as_deref()),
            ),
            Request::Hello { .. }
            | Request::Subscribe
            | Request::Shutdown
            | Request::TgProcessUploadJob { .. } => {
                Reply::Error("unexpected control request".to_owned())
            }
            other => self.handle_tg_request(other),
        }
    }

    fn handle_tg_request(&self, req: Request) -> Reply {
        match req {
            Request::TgReloadTdlib { .. }
            | Request::TgRemoteState
            | Request::TgInitTdlib
            | Request::TgRefreshAuthState
            | Request::TgSubmitPhoneNumber { .. }
            | Request::TgSubmitAuthCode { .. }
            | Request::TgSubmit2faPassword { .. }
            | Request::TgRequestQrLogin
            | Request::TgPollAuthState { .. }
            | Request::TgRefreshProfile
            | Request::TgLogout { .. }
            | Request::TgSetOnline { .. }
            | Request::TgEnsureDriveChannel => self.handle_tg_auth_request(req),
            other => self.handle_tg_drive_request(other),
        }
    }

    fn handle_tg_auth_request(&self, req: Request) -> Reply {
        match req {
            Request::TgReloadTdlib { tdlib_dir } => {
                map_tg_ack(self.daemon.tg_reload_tdlib(tdlib_dir.as_deref()))
            }
            Request::TgRemoteState => {
                map_tg_reply(self.daemon.tg_remote_state(), Reply::TgDriveState)
            }
            Request::TgInitTdlib => map_tg_reply(self.daemon.tg_init_tdlib(), Reply::TgDriveState),
            Request::TgRefreshAuthState => {
                map_tg_reply(self.daemon.tg_refresh_auth_state(), Reply::TgDriveState)
            }
            Request::TgSubmitPhoneNumber { phone_number } => map_tg_reply(
                self.daemon.tg_submit_phone_number(&phone_number),
                Reply::TgDriveState,
            ),
            Request::TgSubmitAuthCode { code } => {
                map_tg_reply(self.daemon.tg_submit_auth_code(&code), Reply::TgDriveState)
            }
            Request::TgSubmit2faPassword { password } => map_tg_reply(
                self.daemon.tg_submit_2fa_password(&password),
                Reply::TgDriveState,
            ),
            Request::TgRequestQrLogin => {
                map_tg_reply(self.daemon.tg_request_qr_login(), Reply::TgQrLink)
            }
            Request::TgPollAuthState { timeout_ms } => map_tg_reply(
                self.daemon.tg_poll_auth_state(timeout_ms),
                Reply::TgDriveState,
            ),
            Request::TgRefreshProfile => {
                map_tg_reply(self.daemon.tg_refresh_profile(), Reply::TgProfile)
            }
            Request::TgLogout { force } => {
                map_tg_reply(self.daemon.tg_logout(force), Reply::TgLogoutSummary)
            }
            Request::TgSetOnline { online } => map_tg_ack(self.daemon.tg_set_online(online)),
            Request::TgEnsureDriveChannel => {
                map_tg_reply(self.daemon.tg_ensure_drive_channel(), Reply::TgChannel)
            }
            _ => Reply::Error("unexpected auth request".to_owned()),
        }
    }

    fn handle_tg_drive_request(&self, req: Request) -> Reply {
        match req {
            Request::TgSync { now_ms } => {
                map_tg_reply(self.daemon.tg_sync(now_ms), Reply::TgSyncReport)
            }
            Request::TgSyncInbox { now_ms } => {
                map_tg_reply(self.daemon.tg_sync_inbox(now_ms), Reply::TgCount)
            }
            Request::TgReconcileMissingMessage { drive_path, now_ms } => map_tg_reply(
                self.daemon
                    .tg_reconcile_missing_message(&drive_path, now_ms),
                Reply::TgBool,
            ),
            Request::TgMaybeFlushManifest { now_ms } => map_tg_reply(
                self.daemon.tg_maybe_flush_manifest(now_ms),
                Reply::TgMaybeManifestFlush,
            ),
            Request::TgFlushManifestNow { now_ms } => map_tg_reply(
                self.daemon.tg_flush_manifest_now(now_ms),
                Reply::TgManifestFlush,
            ),
            Request::TgThumbnail { drive_path } => {
                map_tg_reply(self.daemon.tg_thumbnail(&drive_path), Reply::TgThumbnail)
            }
            Request::TgFetchToCache { drive_path, max } => map_tg_reply(
                self.daemon.tg_fetch_to_cache(&drive_path, max),
                Reply::TgPath,
            ),
            Request::TgMkdir { drive_path, now_ms } => {
                map_tg_ack(self.daemon.tg_mkdir(&drive_path, now_ms))
            }
            Request::TgRename {
                from_path,
                to_path,
                now_ms,
            } => map_tg_ack(self.daemon.tg_rename(&from_path, &to_path, now_ms)),
            Request::TgMoveToTrash { drive_path, now_ms } => map_tg_reply(
                self.daemon.tg_move_to_trash(&drive_path, now_ms),
                Reply::TgTrashList,
            ),
            Request::TgRestoreFromTrash {
                trash_id,
                target_path_override,
                now_ms,
            } => map_tg_reply(
                self.daemon.tg_restore_from_trash(
                    &trash_id,
                    target_path_override.as_deref(),
                    now_ms,
                ),
                Reply::TgDriveNode,
            ),
            Request::TgPermanentlyDeleteTrashEntry { trash_id, now_ms } => map_tg_reply(
                self.daemon
                    .tg_permanently_delete_trash_entry(&trash_id, now_ms),
                Reply::TgDeletedIds,
            ),
            Request::TgEmptyTrash { now_ms } => {
                map_tg_reply(self.daemon.tg_empty_trash(now_ms), Reply::TgDeletedIds)
            }
            Request::TgPurgeExpiredTrash {
                now_ms,
                retention_ms,
            } => map_tg_reply(
                self.daemon.tg_purge_expired_trash(now_ms, retention_ms),
                Reply::TgTrashPurge,
            ),
            Request::TgPermanentDelete { drive_path, now_ms } => map_tg_reply(
                self.daemon.tg_permanent_delete(&drive_path, now_ms),
                Reply::TgDeletedIds,
            ),
            Request::TgSetForegroundUpload { active } => {
                map_tg_ack(self.daemon.tg_set_foreground_upload(active))
            }
            Request::TgCancelUpload { job_id } => map_tg_ack(self.daemon.tg_cancel_upload(job_id)),
            Request::TgProcessUploadQueueOnce { now_ms } => map_tg_reply(
                self.daemon.tg_process_upload_queue_once(now_ms),
                Reply::TgQueueStep,
            ),
            _ => Reply::Error("unexpected control request".to_owned()),
        }
    }

    fn serve_upload_job<S: ClientStream>(&self, stream: &mut S, job_id: i64) -> io::Result<()> {
        let locked = parking_lot::Mutex::new(stream);
        let final_res = self
            .daemon
            .tg_process_upload_job(job_id, &|uploaded, total| {
                let mut guard = locked.lock();
                let _ = write_reply(&mut **guard, &Reply::TgUploadProgress { uploaded, total });
            });
        let reply = map_tg_reply(final_res, Reply::TgQueueStep);
        let mut guard = locked.lock();
        write_reply(&mut **guard, &reply)
    }

    fn serve_subscription<S: ClientStream>(&self, stream: &mut S) -> io::Result<()> {
        let rx = self.daemon.subscribe();
        write_reply(
            stream,
            &Reply::Event(DaemonEvent::StatusChanged(self.daemon.status())),
        )?;

        loop {
            if self.is_stopped() || stream.peer_gone() {
                return Ok(());
            }
            match rx.recv_timeout(SUBSCRIBE_PING_INTERVAL) {
                Ok(event) => {
                    let closing = event == DaemonEvent::ShuttingDown;
                    write_reply(stream, &Reply::Event(event))?;
                    if closing {
                        return Ok(());
                    }
                }
                Err(flume::RecvTimeoutError::Timeout) => {
                    if self.is_stopped() || stream.peer_gone() {
                        return Ok(());
                    }
                    write_reply(stream, &Reply::Ping)?;
                }
                Err(flume::RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    }
}

fn ack_or_error(res: Result<(), crate::daemon::SyncError>) -> Reply {
    match res {
        Ok(()) => Reply::Ack,
        Err(err) => Reply::Error(err.to_string()),
    }
}

fn map_tg_ack(res: Result<(), crate::proto::RemoteRpcError>) -> Reply {
    match res {
        Ok(()) => Reply::Ack,
        Err(err) => Reply::RemoteError(err),
    }
}

fn map_tg_reply<T>(res: Result<T, crate::proto::RemoteRpcError>, ok: fn(T) -> Reply) -> Reply {
    match res {
        Ok(val) => ok(val),
        Err(err) => Reply::RemoteError(err),
    }
}

trait ClientStream: Read + Write + Send {
    fn verify_peer(&self) -> io::Result<()>;
    fn peer_gone(&self) -> bool;
}

// â”€â”€â”€ Windows Named Pipe transport â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

#[cfg(windows)]
struct WinListener {
    sd: SecurityDescriptor,
    allowed_sid: String,
    current: OwnedHandle,
}

#[cfg(windows)]
impl IpcServer {
    fn create_pipe_instance(
        &self,
        sd: &SecurityDescriptor,
        first: bool,
    ) -> io::Result<OwnedHandle> {
        let wide_name = wide(&self.endpoint);
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0.0,
            bInheritHandle: false.into(),
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: wide_name is NUL-terminated; attrs points to a valid SecurityDescriptor for the call.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                (MAX_CLIENTS as u32) + 1,
                PIPE_BUF_BYTES,
                PIPE_BUF_BYTES,
                0,
                Some(&raw const attrs),
            )
        };
        if handle.is_invalid() || handle == INVALID_HANDLE_VALUE {
            let err = windows::core::Error::from_thread();
            if first {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("cannot bind pipe {}: {err}", self.endpoint),
                ));
            }
            return Err(io::Error::other(err));
        }
        Ok(OwnedHandle(handle))
    }

    fn bind_initial(&self) -> io::Result<WinListener> {
        let allowed_sid = current_user_sid().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot resolve current Windows user SID",
            )
        })?;
        let sddl = current_user_pipe_sddl().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot construct current-user pipe SDDL",
            )
        })?;
        let sd = SecurityDescriptor::from_sddl(&sddl).map_err(io::Error::other)?;
        let current = self.create_pipe_instance(&sd, true)?;
        Ok(WinListener {
            sd,
            allowed_sid,
            current,
        })
    }

    fn accept_loop(self: &Arc<Self>, mut listener: WinListener) -> io::Result<()> {
        loop {
            // SAFETY: listener.current is a valid synchronous Named Pipe server handle.
            let connected = unsafe { ConnectNamedPipe(listener.current.0, None) };
            if self.is_stopped() {
                return Ok(());
            }
            if let Err(err) = connected
                && err.code() != ERROR_PIPE_CONNECTED.to_hresult()
            {
                log::warn!("arke-syncd pipe connect failed: {err}");
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            // Enforce MAX_CLIENTS before creating another pipe instance so a client burst never
            // hits nMaxInstances and aborts the accept loop.
            if self.active_clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
                self.active_clients.fetch_sub(1, Ordering::SeqCst);
                log::warn!("arke-syncd reached max concurrent IPC clients ({MAX_CLIENTS})");
                // SAFETY: listener.current is a valid connected Named Pipe handle.
                let _ = unsafe { DisconnectNamedPipe(listener.current.0) };
                continue;
            }
            let next = self.create_pipe_instance(&listener.sd, false)?;
            let pipe = std::mem::replace(&mut listener.current, next);

            let server = Arc::clone(self);
            let allowed_sid = listener.allowed_sid.clone();
            let spawned = std::thread::Builder::new()
                .name("arke-syncd-client".to_owned())
                .spawn(move || {
                    let mut io = WinPipeStream {
                        pipe: &pipe,
                        allowed_sid: &allowed_sid,
                    };
                    if let Err(err) = server.handle_stream(&mut io) {
                        log::debug!("arke-syncd IPC client ended: {err}");
                    }
                    // SAFETY: pipe is a valid connected Named Pipe handle.
                    let _ = unsafe { FlushFileBuffers(pipe.0) };
                    // SAFETY: pipe is a valid connected Named Pipe handle.
                    let _ = unsafe { DisconnectNamedPipe(pipe.0) };
                    server.active_clients.fetch_sub(1, Ordering::SeqCst);
                });
            if let Err(err) = spawned {
                log::warn!("failed to spawn arke-syncd client handler thread: {err}");
                self.active_clients.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn wake_accept_loop(&self) {
        let wide_name = wide(&self.endpoint);
        // SAFETY: wide_name is NUL-terminated; briefly opening wakes a blocked ConnectNamedPipe.
        if let Ok(handle) = unsafe {
            CreateFileW(
                PCWSTR(wide_name.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        } {
            drop(OwnedHandle(handle));
        }
    }
}

#[cfg(windows)]
struct WinPipeStream<'a> {
    pipe: &'a OwnedHandle,
    allowed_sid: &'a str,
}

#[cfg(windows)]
impl Read for WinPipeStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_handle(self.pipe, buf)
    }
}

#[cfg(windows)]
impl Write for WinPipeStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_handle(self.pipe, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
impl ClientStream for WinPipeStream<'_> {
    fn verify_peer(&self) -> io::Result<()> {
        let sid = identify_pipe_client(self.pipe).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot identify IPC pipe client SID",
            )
        })?;
        if sid != self.allowed_sid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "IPC client SID does not match current Windows user",
            ));
        }
        Ok(())
    }

    fn peer_gone(&self) -> bool {
        // SAFETY: self.pipe is a valid pipe handle; PeekNamedPipe checks liveness without reading.
        unsafe { PeekNamedPipe(self.pipe.0, None, 0, None, None, None) }.is_err()
    }
}

#[cfg(windows)]
fn identify_pipe_client(pipe: &OwnedHandle) -> Option<String> {
    // SAFETY: pipe is a valid connected pipe handle whose client has already sent data.
    unsafe { ImpersonateNamedPipeClient(pipe.0) }.ok()?;
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentThread returns a pseudo-handle that requires no closing.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: opening impersonation token with TOKEN_QUERY only while impersonating.
    let open_res = unsafe { OpenThreadToken(thread, TOKEN_QUERY, true, &raw mut token) };
    // SAFETY: always revert impersonation immediately regardless of OpenThreadToken result.
    let revert_res = unsafe { RevertToSelf() };
    if let Err(err) = revert_res {
        log::error!("RevertToSelf failed after client identification: {err}");
        return None;
    }
    open_res.ok()?;
    let owned = OwnedHandle(token);
    token_user_sid(owned.0)
}

// â”€â”€â”€ Non-Windows Unix domain socket transport â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

#[cfg(not(windows))]
impl IpcServer {
    fn bind_initial(&self) -> io::Result<std::os::unix::net::UnixListener> {
        let _ = std::fs::remove_file(&self.endpoint);
        std::os::unix::net::UnixListener::bind(&self.endpoint)
    }

    fn accept_loop(self: &Arc<Self>, listener: std::os::unix::net::UnixListener) -> io::Result<()> {
        for incoming in listener.incoming() {
            if self.is_stopped() {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if self.active_clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
                self.active_clients.fetch_sub(1, Ordering::SeqCst);
                log::warn!("arke-syncd reached max concurrent IPC clients ({MAX_CLIENTS})");
                continue;
            }
            let server = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("arke-syncd-client".to_owned())
                .spawn(move || {
                    let mut io = UnixStreamAdapter(stream);
                    if let Err(err) = server.handle_stream(&mut io) {
                        log::debug!("arke-syncd IPC client ended: {err}");
                    }
                    server.active_clients.fetch_sub(1, Ordering::SeqCst);
                });
            if let Err(err) = spawned {
                log::warn!("failed to spawn arke-syncd client handler thread: {err}");
                self.active_clients.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _ = std::fs::remove_file(&self.endpoint);
        Ok(())
    }

    fn wake_accept_loop(&self) {
        let _ = std::os::unix::net::UnixStream::connect(&self.endpoint);
    }
}

#[cfg(not(windows))]
struct UnixStreamAdapter(std::os::unix::net::UnixStream);

#[cfg(not(windows))]
impl Read for UnixStreamAdapter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

#[cfg(not(windows))]
impl Write for UnixStreamAdapter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(not(windows))]
impl ClientStream for UnixStreamAdapter {
    fn verify_peer(&self) -> io::Result<()> {
        Ok(())
    }

    fn peer_gone(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::client::SyncClient;
    use crate::daemon::{SyncBackend, SyncDaemon, SyncError, TickOutcome};
    use crate::proto::{ConnectionState, DaemonEvent};

    struct TestBackend {
        pending: AtomicU64,
        flushes: AtomicUsize,
        budget: AtomicU64,
        pinned_paths: parking_lot::Mutex<Vec<String>>,
        freed_paths: parking_lot::Mutex<Vec<String>>,
    }

    impl TestBackend {
        fn new(pending: u64) -> Arc<Self> {
            Arc::new(Self {
                pending: AtomicU64::new(pending),
                flushes: AtomicUsize::new(0),
                budget: AtomicU64::new(0),
                pinned_paths: parking_lot::Mutex::new(Vec::new()),
                freed_paths: parking_lot::Mutex::new(Vec::new()),
            })
        }
    }

    impl SyncBackend for TestBackend {
        fn connection_state(&self) -> ConnectionState {
            ConnectionState::Connected {
                account_label: "@nehal".to_owned(),
            }
        }

        fn pending_uploads(&self) -> u64 {
            self.pending.load(Ordering::SeqCst)
        }

        fn tick_sync(&self, _paused: &AtomicBool) -> Result<TickOutcome, SyncError> {
            Ok(TickOutcome::Idle)
        }

        fn flush_manifest(&self) -> Result<(), SyncError> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn set_cache_budget(&self, max_bytes: u64) -> Result<(), SyncError> {
            self.budget.store(max_bytes, Ordering::SeqCst);
            Ok(())
        }

        fn pin_to_device(&self, drive_path: &str) -> Result<(), SyncError> {
            self.pinned_paths.lock().push(drive_path.to_owned());
            Ok(())
        }

        fn free_up_space(&self, drive_path: &str) -> Result<(), SyncError> {
            self.freed_paths.lock().push(drive_path.to_owned());
            Ok(())
        }
    }

    struct TestEndpoint {
        #[cfg(not(windows))]
        _dir: tempfile::TempDir,
        endpoint: String,
    }

    #[cfg_attr(
        windows,
        expect(
            clippy::unnecessary_wraps,
            reason = "non-Windows branch creates a tempfile::TempDir"
        )
    )]
    fn unique_endpoint(tag: &str) -> io::Result<TestEndpoint> {
        #[cfg(windows)]
        {
            Ok(TestEndpoint {
                endpoint: format!(r"\\.\pipe\arke-syncd-test.{tag}.{}", std::process::id()),
            })
        }
        #[cfg(not(windows))]
        {
            let dir = tempfile::tempdir()?;
            let endpoint = dir.path().join(format!("{tag}.sock")).display().to_string();
            Ok(TestEndpoint {
                _dir: dir,
                endpoint,
            })
        }
    }

    #[test]
    fn client_status_pause_resume_and_reconnect_preserves_daemon_state() -> io::Result<()> {
        let ep = unique_endpoint("reconnect")?;
        let backend = TestBackend::new(4);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        // First client connects, verifies status, pauses daemon, then disconnects (simulates arke.exe closing).
        {
            let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
            let status = client.status()?;
            assert!(!status.paused);
            assert_eq!(status.pending_uploads, 4);
            assert_eq!(
                status.connection,
                ConnectionState::Connected {
                    account_label: "@nehal".to_owned()
                }
            );
            client.pause()?;
        }

        // Second client reconnects later and immediately observes preserved paused state and queue count.
        {
            let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
            let status = client.status()?;
            assert!(status.paused, "daemon state must survive client disconnect");
            assert_eq!(status.pending_uploads, 4);
            client.resume()?;
            assert!(!client.status()?.paused);
        }

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    #[test]
    fn subscribe_streams_live_events_and_client_drop_does_not_stop_daemon() -> io::Result<()> {
        let ep = unique_endpoint("subscribe")?;
        let backend = TestBackend::new(2);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        {
            let sub_client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
            let mut sub = sub_client.subscribe()?;

            // Initial snapshot event arrives immediately.
            let first = sub.next_event()?;
            assert!(matches!(first, DaemonEvent::StatusChanged(s) if !s.paused));

            // Control client pauses daemon; subscriber observes it live.
            let mut ctrl = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
            ctrl.pause()?;

            let deadline = Instant::now() + Duration::from_secs(2);
            let mut saw_paused = false;
            while Instant::now() < deadline {
                if let DaemonEvent::StatusChanged(s) = sub.next_event()?
                    && s.paused
                {
                    saw_paused = true;
                    break;
                }
            }
            assert!(saw_paused, "subscriber should receive live Pause event");
        }

        // After subscriber dropped, daemon is still alive and responsive.
        let mut check = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
        assert!(check.status()?.paused);

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    #[test]
    fn shutdown_command_flushes_manifest_and_stops_server() -> io::Result<()> {
        let ep = unique_endpoint("shutdown")?;
        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
        client.shutdown()?;
        drop(client);

        let _ = handle.join();
        assert_eq!(backend.flushes.load(Ordering::SeqCst), 1);
        assert!(daemon.is_shutting_down());
        Ok(())
    }

    #[test]
    fn rejects_wrong_protocol_version() -> io::Result<()> {
        let ep = unique_endpoint("badver")?;
        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        let err = SyncClient::connect_with_version(
            &ep.endpoint,
            crate::proto::VERSION + 99,
            Duration::from_secs(2),
        )
        .err()
        .unwrap_or_else(|| io::Error::other("expected version mismatch"));
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn single_instance_guard_rejects_second_daemon() -> io::Result<()> {
        let name = format!(r"Local\arke-syncd-test-mutex-{}", std::process::id());
        let first = crate::sec::InstanceGuard::acquire(&name)?;
        let second = crate::sec::InstanceGuard::acquire(&name);
        assert!(
            second.is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists),
            "second instance must be rejected with AlreadyExists"
        );
        drop(first);
        // Once released, acquiring succeeds again.
        let _third = crate::sec::InstanceGuard::acquire(&name)?;
        Ok(())
    }

    #[test]
    fn ipc_forwards_cache_budget_pin_and_free_up_space_commands() -> io::Result<()> {
        let ep = unique_endpoint("cache_cmds")?;
        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
        client.set_cache_budget(5 * 1024 * 1024 * 1024)?;
        client.pin_to_device("/Docs/spec.pdf")?;
        client.free_up_space("/Docs/spec.pdf")?;

        assert_eq!(
            backend.budget.load(Ordering::SeqCst),
            5 * 1024 * 1024 * 1024
        );
        assert_eq!(backend.pinned_paths.lock().as_slice(), &["/Docs/spec.pdf"]);
        assert_eq!(backend.freed_paths.lock().as_slice(), &["/Docs/spec.pdf"]);

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    #[test]
    fn ipc_mounts_remounts_and_unmounts_virtual_drive_and_updates_status() -> io::Result<()> {
        use crate::mount::{
            DriveLetter, DriveProbe, MountError, MountManager, MountedVolume, VolumeMounter,
        };
        use crate::vfs::{ReadOnlyVfs, VfsBackend, VfsError, VfsNodeInfo, VfsVolumeInfo};

        struct MiniVfs;
        impl VfsBackend for MiniVfs {
            fn stat(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
                Ok(VfsNodeInfo::directory(drive_path, drive_path, 0, 0))
            }
            fn list_dir(&self, _drive_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
                Ok(Vec::new())
            }
            fn hydrate(&self, drive_path: &str) -> Result<std::path::PathBuf, VfsError> {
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

        struct MiniProbe(Arc<std::sync::atomic::AtomicU32>);
        impl DriveProbe for MiniProbe {
            fn in_use_mask(&self) -> u32 {
                self.0.load(Ordering::SeqCst)
            }
        }

        struct MiniVol {
            letter: DriveLetter,
            mask: Arc<std::sync::atomic::AtomicU32>,
            unmounts: Arc<AtomicUsize>,
        }
        impl MountedVolume for MiniVol {
            fn drive_letter(&self) -> DriveLetter {
                self.letter
            }
            fn unmount(self: Box<Self>) -> Result<(), MountError> {
                self.mask.fetch_and(!self.letter.bit(), Ordering::SeqCst);
                self.unmounts.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        struct MiniMounter {
            mask: Arc<std::sync::atomic::AtomicU32>,
            unmounts: Arc<AtomicUsize>,
        }
        impl VolumeMounter for MiniMounter {
            fn mount(
                &self,
                letter: DriveLetter,
                _vfs: Arc<ReadOnlyVfs>,
            ) -> Result<Box<dyn MountedVolume>, MountError> {
                self.mask.fetch_or(letter.bit(), Ordering::SeqCst);
                Ok(Box::new(MiniVol {
                    letter,
                    mask: Arc::clone(&self.mask),
                    unmounts: Arc::clone(&self.unmounts),
                }))
            }
        }

        let ep = unique_endpoint("mount_ipc")?;
        let backend = TestBackend::new(0);
        let mask = Arc::new(std::sync::atomic::AtomicU32::new(
            DriveLetter::new('C').unwrap().bit(),
        ));
        let unmounts = Arc::new(AtomicUsize::new(0));
        let mgr = MountManager::new(
            ReadOnlyVfs::new(Arc::new(MiniVfs)),
            Arc::new(MiniMounter {
                mask: Arc::clone(&mask),
                unmounts: Arc::clone(&unmounts),
            }),
            Arc::new(MiniProbe(Arc::clone(&mask))),
        );

        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        daemon.attach_mount_manager(Arc::clone(&mgr));

        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
        assert_eq!(client.status()?.mounted_drive, None);

        // Auto-select free drive letter (A:\).
        client.set_drive_letter(None)?;
        assert_eq!(client.status()?.mounted_drive.as_deref(), Some(r"A:\"));

        // Change drive letter in Settings -> cleanly unmounts A:\ and remounts G:\.
        client.set_drive_letter(Some('G'))?;
        assert_eq!(client.status()?.mounted_drive.as_deref(), Some(r"G:\"));
        assert_eq!(unmounts.load(Ordering::SeqCst), 1);

        // Graceful daemon shutdown cleanly unmounts G:\ without data loss.
        client.shutdown()?;
        drop(client);
        let _ = handle.join();
        assert_eq!(unmounts.load(Ordering::SeqCst), 2);
        assert_eq!(mgr.mounted_drive_letter(), None);
        Ok(())
    }

    #[test]
    fn ipc_exposes_and_clears_daemon_error_logs() -> io::Result<()> {
        use crate::proto::{ErrorCategory, ErrorLogEntry};

        let ep = unique_endpoint("error_logs")?;
        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        let id1 = daemon.record_error(ErrorLogEntry {
            id: 0,
            timestamp_ms: 1_700_000_000_000,
            category: ErrorCategory::FileTooLarge,
            path: Some("/Videos/4k.mkv".to_owned()),
            message: "Skipped '/Videos/4k.mkv': exceeds 2 GB limit".to_owned(),
        });
        let id2 = daemon.record_error(ErrorLogEntry {
            id: 0,
            timestamp_ms: 1_700_000_005_000,
            category: ErrorCategory::Conflict,
            path: Some("/Docs/spec.md".to_owned()),
            message: "Conflict copy saved".to_owned(),
        });
        assert!(id2 > id1);

        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
        let logs = client.error_logs()?;
        assert_eq!(logs.len(), 2);
        // Newest-first ordering.
        assert_eq!(logs[0].id, id2);
        assert_eq!(logs[0].category, ErrorCategory::Conflict);
        assert_eq!(logs[1].id, id1);
        assert_eq!(logs[1].category, ErrorCategory::FileTooLarge);

        // Clear single entry by ID.
        client.clear_error_log(Some(id1))?;
        let remaining = client.error_logs()?;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, id2);

        // Clear all entries.
        client.clear_error_log(None)?;
        assert!(client.error_logs()?.is_empty());

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    struct MiniFolderBackend {
        uploaded: parking_lot::Mutex<Vec<String>>,
    }

    impl crate::folder_sync::FolderSyncBackend for MiniFolderBackend {
        fn max_file_size(&self) -> u64 {
            2_000 * 1024 * 1024
        }

        fn is_premium(&self) -> bool {
            false
        }

        fn is_remote_ready(&self) -> bool {
            true
        }

        fn list_remote_subtree(
            &self,
            _remote_root: &str,
        ) -> Result<Vec<crate::folder_sync::RemoteItem>, String> {
            Ok(Vec::new())
        }

        fn ensure_remote_folder(&self, _drive_path: &str) -> Result<(), String> {
            Ok(())
        }

        fn link_dedup_if_available(
            &self,
            _drive_path: &str,
            _local_path: &std::path::Path,
            _sha256: &str,
            _size: u64,
            _mtime_ms: i64,
        ) -> Result<Option<i64>, String> {
            Ok(None)
        }

        fn enqueue_upload(
            &self,
            _local_path: &std::path::Path,
            target_drive_path: &str,
            _is_live_edit: bool,
            _keep_both: bool,
        ) -> Result<(), String> {
            self.uploaded.lock().push(target_drive_path.to_owned());
            Ok(())
        }

        fn rename_remote(
            &self,
            _from_drive_path: &str,
            _to_drive_path: &str,
        ) -> Result<(), String> {
            Ok(())
        }

        fn move_remote_to_trash(&self, _drive_path: &str) -> Result<(), String> {
            Ok(())
        }

        fn download_remote_file(
            &self,
            _drive_path: &str,
            _dest_local_path: &std::path::Path,
        ) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn ipc_configures_queries_and_drives_selective_local_sync_folders() -> io::Result<()> {
        use std::time::Instant;

        use crate::folder_sync::{FolderSyncBackend, FolderSyncOptions, LocalFolderSyncManager};
        use crate::proto::SyncFolderConfig;

        let dir = tempfile::tempdir()?;
        let projects = dir.path().join("Projects");
        std::fs::create_dir_all(&projects)?;
        std::fs::write(projects.join("readme.md"), b"hello")?;

        let ep = unique_endpoint("sync_folders")?;
        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(30),
        );
        let folder_backend = Arc::new(MiniFolderBackend {
            uploaded: parking_lot::Mutex::new(Vec::new()),
        });
        let daemon_err = Arc::clone(&daemon);
        let folder_sync = Arc::new(LocalFolderSyncManager::new(
            Arc::clone(&folder_backend) as Arc<dyn FolderSyncBackend>,
            FolderSyncOptions {
                debounce: Duration::from_millis(40),
                pc_name: "LAPTOP-01".to_owned(),
                state_path: Some(dir.path().join("state.json")),
                config_path: Some(dir.path().join("cfg.json")),
                watch_fs: false,
            },
            Arc::new(|_| true),
            Arc::new(move |entry| {
                let _ = daemon_err.record_error(entry);
            }),
        ));
        daemon.attach_folder_sync_manager(folder_sync);

        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
        client.set_sync_folders(
            vec![SyncFolderConfig {
                local_path: projects.display().to_string(),
                remote_path: String::new(),
                enabled: true,
                smart_synced: false,
            }],
            vec!["*.log".to_owned()],
        )?;

        let (folders, patterns) = client.sync_folders()?;
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].remote_path, "/Computers/LAPTOP-01/Projects");
        assert_eq!(patterns, vec!["*.log".to_owned()]);

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_upload = false;
        while Instant::now() < deadline {
            if folder_backend
                .uploaded
                .lock()
                .iter()
                .any(|p| p == "/Computers/LAPTOP-01/Projects/readme.md")
            {
                saw_upload = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            saw_upload,
            "expected daemon loop to sync readme.md under /Computers/LAPTOP-01/Projects"
        );

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    struct GuardProbe(Arc<std::sync::atomic::AtomicU32>);
    impl crate::mount::DriveProbe for GuardProbe {
        fn in_use_mask(&self) -> u32 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct GuardVol {
        letter: crate::mount::DriveLetter,
        mask: Arc<std::sync::atomic::AtomicU32>,
    }

    impl crate::mount::MountedVolume for GuardVol {
        fn drive_letter(&self) -> crate::mount::DriveLetter {
            self.letter
        }

        fn unmount(self: Box<Self>) -> Result<(), crate::mount::MountError> {
            self.mask.fetch_and(!self.letter.bit(), Ordering::SeqCst);
            Ok(())
        }
    }

    struct GuardMounter(Arc<std::sync::atomic::AtomicU32>);
    impl crate::mount::VolumeMounter for GuardMounter {
        fn mount(
            &self,
            letter: crate::mount::DriveLetter,
            _vfs: Arc<crate::vfs::ArcDriveVfs>,
        ) -> Result<Box<dyn crate::mount::MountedVolume>, crate::mount::MountError> {
            self.0.fetch_or(letter.bit(), Ordering::SeqCst);
            Ok(Box::new(GuardVol {
                letter,
                mask: Arc::clone(&self.0),
            }))
        }
    }

    #[test]
    fn ipc_surfaces_unmount_pause_and_resolves_mass_delete_alerts() -> io::Result<()> {
        use std::sync::atomic::AtomicU32;

        use crate::mount::MountManager;
        use crate::proto::{GuardScope, MassDeleteDecision, RootPauseReason};
        use crate::vfs::{ArcDriveVfs, TelegramVfsBackend};

        let tmp = tempfile::tempdir()?;
        let drive = Arc::new(
            arke_remote::tg::TelegramDrive::with_transport(
                Arc::new(arke_remote::tg_ffi::MockTdJson::new()),
                arke_remote::tg_ffi::TdClientConfig {
                    request_timeout: Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                arke_remote::tg::TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .map_err(io::Error::other)?,
        );
        for i in 1..=6 {
            let path = format!("/Docs/doc{i}.txt");
            let sha = arke_remote::tg_store::hash_bytes(path.as_bytes());
            drive
                .upsert_file_reference(
                    arke_remote::tg_store::FileReference::new(
                        &path,
                        path.len() as u64,
                        1_700_000_000_000,
                        Some(sha),
                        i,
                        format!("f{i}"),
                        None,
                    )
                    .map_err(io::Error::other)?,
                )
                .map_err(io::Error::other)?;
        }

        let ep = unique_endpoint("safety_guard")?;
        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(40),
        );
        let vfs = ArcDriveVfs::new_writable(
            Arc::new(TelegramVfsBackend::new(Arc::clone(&drive))),
            drive.vfs_staging_dir(),
        );
        let mask = Arc::new(AtomicU32::new(1 << (b'C' - b'A')));
        let mount = MountManager::new(
            Arc::clone(&vfs),
            Arc::new(GuardMounter(Arc::clone(&mask))),
            Arc::new(GuardProbe(Arc::clone(&mask))),
        );
        daemon.attach_vfs(Arc::clone(&vfs));
        daemon.attach_mount_manager(mount);

        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;
        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;

        // 1. Mount then unmount virtual drive -> pauses VirtualDrive without deleting any files!
        client.set_drive_letter(Some('G'))?;
        assert!(client.status()?.paused_roots.is_empty());
        client.unmount_drive()?;
        let st_unmounted = client.status()?;
        assert_eq!(st_unmounted.paused_roots.len(), 1);
        assert_eq!(st_unmounted.paused_roots[0].scope, GuardScope::VirtualDrive);
        assert_eq!(
            st_unmounted.paused_roots[0].reason,
            RootPauseReason::VolumeUnmounted
        );
        assert!(drive.stat_node("/Docs/doc1.txt").unwrap().is_some());

        // Remounting resumes cleanly.
        client.set_drive_letter(Some('G'))?;
        assert!(client.status()?.paused_roots.is_empty());

        // 2. Mass-delete burst (>50% of 6 files) -> surfaces alert over IPC & supports RejectAndRestore.
        vfs.delete(r"\Docs\doc1.txt").unwrap();
        vfs.delete(r"\Docs\doc2.txt").unwrap();
        vfs.delete(r"\Docs\doc3.txt").unwrap();
        assert!(vfs.delete(r"\Docs\doc4.txt").is_err());

        let alerts = client.mass_delete_alerts()?;
        assert_eq!(alerts.len(), 1);
        assert_eq!(client.status()?.pending_alerts.len(), 1);

        client.resolve_mass_delete(alerts[0].id, MassDeleteDecision::RejectAndRestore)?;
        assert!(client.mass_delete_alerts()?.is_empty());
        assert!(client.status()?.paused_roots.is_empty());
        for i in 1..=6 {
            assert!(
                drive
                    .stat_node(&format!("/Docs/doc{i}.txt"))
                    .unwrap()
                    .is_some()
            );
        }

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    fn seed_test_drive_file(
        drive: &arke_remote::tg::TelegramDrive,
        drive_path: &str,
        bytes: &[u8],
        msg_id: i64,
        file_id: &str,
    ) -> io::Result<String> {
        let sha = arke_remote::tg_store::hash_bytes(bytes);
        let file_ref = arke_remote::tg_store::FileReference::new(
            drive_path,
            bytes.len() as u64,
            1_700_000_000_000,
            Some(sha.clone()),
            msg_id,
            file_id.to_owned(),
            None,
        )
        .map_err(io::Error::other)?;
        drive
            .upsert_file_reference(file_ref)
            .map_err(io::Error::other)?;
        Ok(sha)
    }

    struct DirBackedVol {
        letter: crate::mount::DriveLetter,
        root_dir: String,
        mask: Arc<std::sync::atomic::AtomicU32>,
    }

    impl crate::mount::MountedVolume for DirBackedVol {
        fn drive_letter(&self) -> crate::mount::DriveLetter {
            self.letter
        }

        fn root_path(&self) -> String {
            self.root_dir.clone()
        }

        fn unmount(self: Box<Self>) -> Result<(), crate::mount::MountError> {
            self.mask.fetch_and(!self.letter.bit(), Ordering::SeqCst);
            Ok(())
        }
    }

    struct DirBackedMounter {
        root_dir: String,
        mask: Arc<std::sync::atomic::AtomicU32>,
    }

    impl crate::mount::VolumeMounter for DirBackedMounter {
        fn mount(
            &self,
            letter: crate::mount::DriveLetter,
            _vfs: Arc<crate::vfs::ArcDriveVfs>,
        ) -> Result<Box<dyn crate::mount::MountedVolume>, crate::mount::MountError> {
            self.mask.fetch_or(letter.bit(), Ordering::SeqCst);
            Ok(Box::new(DirBackedVol {
                letter,
                root_dir: self.root_dir.clone(),
                mask: Arc::clone(&self.mask),
            }))
        }
    }

    fn build_smart_sync_test_daemon(
        drive: &Arc<arke_remote::tg::TelegramDrive>,
        vroot: &std::path::Path,
        config_path: std::path::PathBuf,
    ) -> Arc<SyncDaemon> {
        use std::sync::atomic::AtomicU32;

        use crate::folder_sync::{
            FolderSyncBackend, FolderSyncOptions, LocalFolderSyncManager, TelegramFolderSyncBackend,
        };
        use crate::mount::MountManager;
        use crate::smart_sync::{SmartSyncManager, TelegramSmartSyncBackend};
        use crate::vfs::{ArcDriveVfs, TelegramVfsBackend};

        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start_paused(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let vfs = ArcDriveVfs::new_writable(
            Arc::new(TelegramVfsBackend::new(Arc::clone(drive))),
            drive.vfs_staging_dir(),
        );
        let mask = Arc::new(AtomicU32::new(1 << (b'C' - b'A')));
        let mount = MountManager::new(
            Arc::clone(&vfs),
            Arc::new(DirBackedMounter {
                root_dir: vroot.display().to_string(),
                mask: Arc::clone(&mask),
            }),
            Arc::new(GuardProbe(mask)),
        );
        daemon.attach_vfs(vfs);
        daemon.attach_mount_manager(mount);
        daemon
            .set_drive_letter(Some('A'))
            .expect("mount test drive");

        let folder_err_daemon = Arc::clone(&daemon);
        let folder_sync = Arc::new(LocalFolderSyncManager::new(
            Arc::new(TelegramFolderSyncBackend::new(Arc::clone(drive)))
                as Arc<dyn FolderSyncBackend>,
            FolderSyncOptions {
                debounce: Duration::from_secs(60),
                pc_name: "LAPTOP".to_owned(),
                state_path: None,
                config_path: Some(config_path),
                watch_fs: false,
            },
            Arc::new(|_| true),
            Arc::new(move |entry| {
                let _ = folder_err_daemon.record_error(entry);
            }),
        ));
        daemon.attach_folder_sync_manager(folder_sync);

        let smart_err_daemon = Arc::clone(&daemon);
        let smart_sync = Arc::new(SmartSyncManager::with_defaults(
            Arc::new(TelegramSmartSyncBackend::new(Arc::clone(drive))),
            Arc::new(move |entry| {
                let _ = smart_err_daemon.record_error(entry);
            }),
        ));
        daemon.attach_smart_sync_manager(smart_sync);
        daemon
    }

    #[test]
    fn ipc_smart_sync_frees_local_folder_and_pins_subfolder_exempt_from_eviction() -> io::Result<()>
    {
        use crate::proto::SyncFolderConfig;
        use crate::smart_sync::{
            DirectoryLinkDriver as _, SystemDirectoryLinkDriver, is_path_directory_link,
        };

        let tmp = tempfile::tempdir()?;
        let drive = Arc::new(
            arke_remote::tg::TelegramDrive::with_transport(
                Arc::new(arke_remote::tg_ffi::MockTdJson::new()),
                arke_remote::tg_ffi::TdClientConfig {
                    request_timeout: Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                arke_remote::tg::TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .map_err(io::Error::other)?,
        );

        let local_folder = tmp.path().join("Projects");
        std::fs::create_dir_all(local_folder.join("sub"))?;
        let file_a = b"alpha-synced-content";
        let file_b = b"beta-nested-content";
        std::fs::write(local_folder.join("a.txt"), file_a)?;
        std::fs::write(local_folder.join("sub").join("b.txt"), file_b)?;

        let vroot = tmp.path().join("virtual_drive");
        let vtarget = vroot.join("Computers").join("LAPTOP").join("Projects");
        std::fs::create_dir_all(vtarget.join("sub"))?;
        std::fs::write(vtarget.join("a.txt"), file_a)?;
        std::fs::write(vtarget.join("sub").join("b.txt"), file_b)?;

        // Persist ONLY a.txt first so b.txt is still unsynced.
        let _ = seed_test_drive_file(
            &drive,
            "/Computers/LAPTOP/Projects/a.txt",
            file_a,
            101,
            "fa",
        )?;

        let ep = unique_endpoint("smart_sync")?;
        let daemon = build_smart_sync_test_daemon(&drive, &vroot, tmp.path().join("folders.json"));
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;
        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;

        let local_str = local_folder.display().to_string();
        client.set_sync_folders(
            vec![SyncFolderConfig {
                local_path: local_str.clone(),
                remote_path: "/Computers/LAPTOP/Projects".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )?;

        // 1. Free up space blocks while b.txt is unsynced and preserves all local bytes.
        let err = client
            .free_up_space(local_str.clone())
            .expect_err("must block when b.txt is unsynced");
        assert!(err.to_string().contains("unsynced"));
        assert!(!is_path_directory_link(&local_folder));
        assert_eq!(
            std::fs::read(local_folder.join("sub").join("b.txt"))?,
            file_b
        );

        // 2. Persist b.txt -> Free up space succeeds and converts folder to a virtual-drive link.
        let sha_b = seed_test_drive_file(
            &drive,
            "/Computers/LAPTOP/Projects/sub/b.txt",
            file_b,
            102,
            "fb",
        )?;
        client.free_up_space(local_str)?;
        assert!(is_path_directory_link(&local_folder));
        let (folders, _) = client.sync_folders()?;
        assert!(folders[0].smart_synced);
        assert_eq!(std::fs::read(local_folder.join("a.txt"))?, file_a);

        // 3. Seed Content Cache for b.txt & Pin subfolder via its local path -> exempt from LRU!
        drive
            .vfs_link_dedup_file(
                "/Computers/LAPTOP/Projects/sub/b.txt",
                &vtarget.join("sub").join("b.txt"),
                &sha_b,
                file_b.len() as u64,
                1_700_000_000_000,
            )
            .map_err(io::Error::other)?;
        client.pin_to_device(local_folder.join("sub").display().to_string())?;
        assert!(
            drive
                .is_pinned("/Computers/LAPTOP/Projects/sub/b.txt")
                .map_err(io::Error::other)?
        );
        let _ = drive
            .set_content_cache_max_bytes(1)
            .map_err(io::Error::other)?;
        assert!(
            drive
                .is_pinned("/Computers/LAPTOP/Projects/sub/b.txt")
                .map_err(io::Error::other)?
        );

        SystemDirectoryLinkDriver
            .remove_directory_link(&local_folder)
            .map_err(io::Error::other)?;
        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    #[test]
    fn ipc_streams_live_transfer_rates_and_resolves_categorized_error_logs() -> io::Result<()> {
        use crate::daemon::TransferTelemetry;
        use crate::proto::{ErrorCategory, ErrorLogEntry};

        struct TelemetryBackend {
            retried: parking_lot::Mutex<Vec<Option<String>>>,
        }

        impl SyncBackend for TelemetryBackend {
            fn connection_state(&self) -> ConnectionState {
                ConnectionState::Connected {
                    account_label: "@tray_user".to_owned(),
                }
            }

            fn pending_uploads(&self) -> u64 {
                3
            }

            fn transfer_telemetry(&self) -> TransferTelemetry {
                TransferTelemetry {
                    active_transfers: 2,
                    upload_bytes_per_sec: 2_097_152,
                    download_bytes_per_sec: 1_048_576,
                }
            }

            fn retry_failed_uploads(&self, path_filter: Option<&str>) -> Result<usize, SyncError> {
                self.retried.lock().push(path_filter.map(str::to_owned));
                Ok(1)
            }

            fn tick_sync(&self, _paused: &AtomicBool) -> Result<TickOutcome, SyncError> {
                Ok(TickOutcome::Idle)
            }

            fn flush_manifest(&self) -> Result<(), SyncError> {
                Ok(())
            }
        }

        let ep = unique_endpoint("tray_telemetry_and_retry")?;
        let backend = Arc::new(TelemetryBackend {
            retried: parking_lot::Mutex::new(Vec::new()),
        });
        let daemon = SyncDaemon::start_paused(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(40),
        );
        let sync_err_id = daemon.record_error(ErrorLogEntry {
            id: 0,
            timestamp_ms: 1_700_000_000_000,
            category: ErrorCategory::SyncFailed,
            path: Some("/Docs/report.docx".to_owned()),
            message: "network timeout uploading report.docx".to_owned(),
        });
        let conflict_id = daemon.record_error(ErrorLogEntry {
            id: 0,
            timestamp_ms: 1_700_000_000_100,
            category: ErrorCategory::Conflict,
            path: Some("/Docs/notes.md".to_owned()),
            message: "kept both versions".to_owned(),
        });

        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;
        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;

        let status = client.status()?;
        assert_eq!(status.active_transfers, 2);
        assert_eq!(status.upload_bytes_per_sec, 2_097_152);
        assert_eq!(status.download_bytes_per_sec, 1_048_576);
        assert_eq!(status.error_log_count, 2);

        // Retrying a SyncFailed entry while globally paused must NOT erase it.
        assert!(client.retry_error_log(sync_err_id).is_err());
        assert_eq!(client.status()?.error_log_count, 2);

        client.resume()?;
        client.retry_error_log(sync_err_id)?;
        assert_eq!(
            backend.retried.lock().clone(),
            vec![Some("/Docs/report.docx".to_owned())]
        );
        assert_eq!(client.status()?.error_log_count, 1);

        // "Keep Both" acknowledges and clears the conflict entry cleanly.
        client.retry_error_log(conflict_id)?;
        assert_eq!(client.status()?.error_log_count, 0);
        assert!(client.error_logs()?.is_empty());

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    mod shell_test_fakes {
        use std::collections::HashMap;
        use std::io;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        use arke_remote::tg::DrivePathSyncStatus;

        use crate::daemon::{SyncBackend, SyncError, TickOutcome};
        use crate::folder_sync::{FolderSyncBackend, RemoteItem};
        use crate::mount::{DriveLetter, DriveProbe, MountError, MountedVolume, VolumeMounter};
        use crate::proto::ConnectionState;
        use crate::vfs::{ArcDriveVfs, VfsBackend, VfsError, VfsNodeInfo, VfsVolumeInfo};

        pub(super) struct ShellMockBackend {
            pub(super) statuses: parking_lot::Mutex<HashMap<String, DrivePathSyncStatus>>,
        }

        impl SyncBackend for ShellMockBackend {
            fn connection_state(&self) -> ConnectionState {
                ConnectionState::Connected {
                    account_label: "@shell_user".to_owned(),
                }
            }
            fn pending_uploads(&self) -> u64 {
                0
            }
            fn tick_sync(&self, _paused: &AtomicBool) -> Result<TickOutcome, SyncError> {
                Ok(TickOutcome::Idle)
            }
            fn flush_manifest(&self) -> Result<(), SyncError> {
                Ok(())
            }
            fn drive_path_sync_status(&self, drive_path: &str) -> DrivePathSyncStatus {
                self.statuses
                    .lock()
                    .get(drive_path)
                    .copied()
                    .unwrap_or_default()
            }
        }

        pub(super) struct EmptyVfsBackend;
        impl VfsBackend for EmptyVfsBackend {
            fn stat(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
                Ok(VfsNodeInfo::directory(drive_path, drive_path, 0, 0))
            }
            fn list_dir(&self, _drive_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
                Ok(Vec::new())
            }
            fn hydrate(&self, drive_path: &str) -> Result<std::path::PathBuf, VfsError> {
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

        pub(super) struct FakeProbe(pub(super) Arc<std::sync::atomic::AtomicU32>);
        impl DriveProbe for FakeProbe {
            fn in_use_mask(&self) -> u32 {
                self.0.load(std::sync::atomic::Ordering::SeqCst)
            }
        }

        pub(super) struct FakeVol {
            letter: DriveLetter,
            mask: Arc<std::sync::atomic::AtomicU32>,
        }
        impl MountedVolume for FakeVol {
            fn drive_letter(&self) -> DriveLetter {
                self.letter
            }
            fn unmount(self: Box<Self>) -> Result<(), MountError> {
                self.mask
                    .fetch_and(!self.letter.bit(), std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }

        pub(super) struct FakeMounter(pub(super) Arc<std::sync::atomic::AtomicU32>);
        impl VolumeMounter for FakeMounter {
            fn mount(
                &self,
                letter: DriveLetter,
                _vfs: Arc<ArcDriveVfs>,
            ) -> Result<Box<dyn MountedVolume>, MountError> {
                self.0
                    .fetch_or(letter.bit(), std::sync::atomic::Ordering::SeqCst);
                Ok(Box::new(FakeVol {
                    letter,
                    mask: Arc::clone(&self.0),
                }))
            }
        }

        pub(super) struct NoopFolderBackend;
        impl FolderSyncBackend for NoopFolderBackend {
            fn max_file_size(&self) -> u64 {
                100 * 1024 * 1024
            }
            fn is_premium(&self) -> bool {
                false
            }
            fn is_remote_ready(&self) -> bool {
                true
            }
            fn list_remote_subtree(&self, _remote_root: &str) -> Result<Vec<RemoteItem>, String> {
                Ok(Vec::new())
            }
            fn ensure_remote_folder(&self, _drive_path: &str) -> Result<(), String> {
                Ok(())
            }
            fn link_dedup_if_available(
                &self,
                _drive_path: &str,
                _local_path: &std::path::Path,
                _sha256: &str,
                _size: u64,
                _mtime_ms: i64,
            ) -> Result<Option<i64>, String> {
                Ok(None)
            }
            fn enqueue_upload(
                &self,
                _local_path: &std::path::Path,
                _target_drive_path: &str,
                _is_live_edit: bool,
                _keep_both: bool,
            ) -> Result<(), String> {
                Ok(())
            }
            fn rename_remote(&self, _from: &str, _to: &str) -> Result<(), String> {
                Ok(())
            }
            fn move_remote_to_trash(&self, _drive_path: &str) -> Result<(), String> {
                Ok(())
            }
            fn download_remote_file(
                &self,
                _drive_path: &str,
                _dest: &std::path::Path,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        fn sample_statuses() -> HashMap<String, DrivePathSyncStatus> {
            use arke_remote::tg::DriveNodePresence;
            use arke_remote::tg_store::QueuePrefixStatus;
            let file = |cached: bool, pending: bool, failed: bool| DrivePathSyncStatus {
                presence: DriveNodePresence::File {
                    cached_locally: cached,
                },
                queue: QueuePrefixStatus {
                    has_pending: pending,
                    has_failed: failed,
                },
            };
            HashMap::from([
                ("/Docs/synced.pdf".to_owned(), file(true, false, false)),
                ("/Docs/cloud.mkv".to_owned(), file(false, false, false)),
                ("/Docs/uploading.bin".to_owned(), file(true, true, false)),
                ("/Docs/failed.bin".to_owned(), file(true, false, true)),
                (
                    "/Computers/TEST-PC/SyncedWork/notes.txt".to_owned(),
                    file(true, false, false),
                ),
                (
                    "/Computers/TEST-PC/SmartPhotos/pic.jpg".to_owned(),
                    file(false, false, false),
                ),
            ])
        }

        pub(super) fn build_shell_daemon(
            synced_dir: &std::path::Path,
            smart_dir: &std::path::Path,
        ) -> io::Result<Arc<crate::daemon::SyncDaemon>> {
            use crate::folder_sync::{FolderSyncOptions, LocalFolderSyncManager};
            use crate::mount::MountManager;
            use crate::proto::SyncFolderConfig;

            let backend = Arc::new(ShellMockBackend {
                statuses: parking_lot::Mutex::new(sample_statuses()),
            });
            let daemon = crate::daemon::SyncDaemon::start_paused(
                backend as Arc<dyn SyncBackend>,
                std::time::Duration::from_millis(50),
            );
            let mask = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let mount = MountManager::new(
                ArcDriveVfs::new(Arc::new(EmptyVfsBackend)),
                Arc::new(FakeMounter(Arc::clone(&mask))),
                Arc::new(FakeProbe(mask)),
            );
            daemon.attach_mount_manager(mount);
            daemon
                .set_drive_letter(Some('A'))
                .map_err(io::Error::other)?;
            daemon.attach_folder_sync_manager(Arc::new(LocalFolderSyncManager::new(
                Arc::new(NoopFolderBackend),
                FolderSyncOptions {
                    pc_name: "TEST-PC".to_owned(),
                    watch_fs: false,
                    ..FolderSyncOptions::default()
                },
                Arc::new(|_| true),
                Arc::new(|_| {}),
            )));
            daemon
                .set_sync_folders(
                    vec![
                        SyncFolderConfig {
                            local_path: synced_dir.display().to_string(),
                            remote_path: "/Computers/TEST-PC/SyncedWork".to_owned(),
                            enabled: true,
                            smart_synced: false,
                        },
                        SyncFolderConfig {
                            local_path: smart_dir.display().to_string(),
                            remote_path: "/Computers/TEST-PC/SmartPhotos".to_owned(),
                            enabled: true,
                            smart_synced: true,
                        },
                    ],
                    Vec::new(),
                )
                .map_err(io::Error::other)?;
            Ok(daemon)
        }
    }

    #[test]
    fn query_shell_state_and_register_sync_folder_over_ipc() -> io::Result<()> {
        use crate::proto::{ShellPathKind, SyncBadge};

        let tmp = tempfile::tempdir()?;
        let synced_dir = tmp.path().join("SyncedWork");
        let smart_dir = tmp.path().join("SmartPhotos");
        let unsynced_dir = tmp.path().join("UnsyncedDesign");
        std::fs::create_dir_all(&synced_dir)?;
        std::fs::create_dir_all(&smart_dir)?;
        std::fs::create_dir_all(&unsynced_dir)?;
        let synced_file = synced_dir.join("notes.txt");
        let ignored_file = synced_dir.join("draft.tmp");
        std::fs::write(&synced_file, b"hello")?;
        std::fs::write(&ignored_file, b"temp")?;

        let daemon = shell_test_fakes::build_shell_daemon(&synced_dir, &smart_dir)?;
        let ep = unique_endpoint("shell_state_ipc")?;
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;
        let mut client = SyncClient::connect_fast(&ep.endpoint, Duration::from_millis(500))?;

        let s_synced = client.query_shell_state(r"A:\Docs\synced.pdf")?;
        assert_eq!(s_synced.badge, SyncBadge::Synced);
        assert_eq!(s_synced.kind, ShellPathKind::VirtualDrive);
        assert!(s_synced.actions.pin_to_device && s_synced.actions.free_up_space);
        assert!(!s_synced.actions.sync_folder);

        assert_eq!(
            client.query_shell_state(r"A:\Docs\cloud.mkv")?.badge,
            SyncBadge::CloudOnly
        );
        assert_eq!(
            client.query_shell_state(r"A:\Docs\uploading.bin")?.badge,
            SyncBadge::Syncing
        );
        assert_eq!(
            client.query_shell_state(r"A:\Docs\failed.bin")?.badge,
            SyncBadge::Error
        );
        assert_eq!(
            client
                .query_shell_state(r"A:\Docs\report (conflict TEST-PC 2026-12-17).docx")?
                .badge,
            SyncBadge::Error
        );
        assert_eq!(
            client
                .query_shell_state(synced_file.display().to_string())?
                .badge,
            SyncBadge::Synced
        );
        assert_eq!(
            client
                .query_shell_state(ignored_file.display().to_string())?
                .badge,
            SyncBadge::None
        );

        let s_smart = client.query_shell_state(smart_dir.join("pic.jpg").display().to_string())?;
        assert_eq!(s_smart.badge, SyncBadge::CloudOnly);
        assert_eq!(s_smart.kind, ShellPathKind::SmartSyncedFolder);
        assert!(s_smart.actions.pin_to_device && s_smart.actions.free_up_space);

        let s_unsynced = client.query_shell_state(unsynced_dir.display().to_string())?;
        assert_eq!(s_unsynced.kind, ShellPathKind::Unmanaged);
        assert!(s_unsynced.actions.sync_folder);

        client.register_sync_folder(unsynced_dir.display().to_string(), None)?;
        let (folders, _) = client.sync_folders()?;
        assert!(
            folders
                .iter()
                .any(|f| f.remote_path == "/Computers/TEST-PC/UnsyncedDesign" && f.enabled)
        );
        let s_after = client.query_shell_state(unsynced_dir.display().to_string())?;
        assert_eq!(s_after.kind, ShellPathKind::SyncedLocalFolder);
        assert_eq!(s_after.badge, SyncBadge::Synced);
        assert!(!s_after.actions.sync_folder && s_after.actions.free_up_space);

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }

    #[test]
    fn connect_fast_fails_immediately_when_stopped_and_times_out_when_daemon_hangs()
    -> io::Result<()> {
        let missing = unique_endpoint("missing_fast_connect")?;
        let started = Instant::now();
        let err = SyncClient::connect_fast(&missing.endpoint, Duration::from_secs(2))
            .err()
            .expect("missing pipe must fail fast");
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "connect_fast must fail immediately when daemon is stopped (took {:?})",
            started.elapsed()
        );
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);

        // Simulate a hung daemon that accepts a connection and never replies to Hello.
        #[cfg(windows)]
        {
            let hung = unique_endpoint("hung_daemon_fast_timeout")?;
            let wide_name = wide(&hung.endpoint);
            // SAFETY: wide_name is NUL-terminated; test-only single pipe instance.
            let pipe = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide_name.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    4096,
                    4096,
                    0,
                    None,
                )
            };
            assert!(!pipe.is_invalid());
            let owned = OwnedHandle(pipe);
            let release = Arc::new(AtomicBool::new(false));
            let release_bg = Arc::clone(&release);
            let bg = std::thread::spawn(move || {
                let owned = owned;
                // SAFETY: owned holds a valid server Named Pipe handle.
                let _ = unsafe { ConnectNamedPipe(owned.0, None) };
                while !release_bg.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                // SAFETY: owned holds a valid connected Named Pipe handle.
                let _ = unsafe { DisconnectNamedPipe(owned.0) };
            });

            let t0 = Instant::now();
            let err = SyncClient::connect_fast(&hung.endpoint, Duration::from_millis(120))
                .err()
                .expect("hung daemon must time out");
            let elapsed = t0.elapsed();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(
                elapsed < Duration::from_secs(1),
                "hung daemon timeout took too long: {elapsed:?}"
            );
            release.store(true, Ordering::SeqCst);
            let _ = bg.join();
        }
        Ok(())
    }

    struct LifecycleBackend {
        state: parking_lot::Mutex<ConnectionState>,
        flushes: AtomicUsize,
        trash_sweeps: AtomicUsize,
    }

    impl SyncBackend for LifecycleBackend {
        fn connection_state(&self) -> ConnectionState {
            self.state.lock().clone()
        }
        fn pending_uploads(&self) -> u64 {
            0
        }
        fn tick_sync(&self, _paused: &AtomicBool) -> Result<TickOutcome, SyncError> {
            Ok(TickOutcome::Idle)
        }
        fn flush_manifest(&self) -> Result<(), SyncError> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn purge_expired_trash(&self) -> Result<crate::daemon::TrashSweepOutcome, SyncError> {
            self.trash_sweeps.fetch_add(1, Ordering::SeqCst);
            Ok(crate::daemon::TrashSweepOutcome::Completed { purged: 0 })
        }
    }

    #[test]
    fn auto_remounts_configured_letter_when_signed_in_and_graceful_stop_unmounts_without_deletes()
    -> io::Result<()> {
        use crate::lifecycle::{StopOutcome, graceful_stop_daemon, load_configured_drive_letter};
        use crate::mount::{DriveLetter, MountError, MountManager, MountedVolume, VolumeMounter};
        use crate::vfs::ArcDriveVfs;

        struct CountedVol {
            letter: DriveLetter,
            mask: Arc<std::sync::atomic::AtomicU32>,
            unmounts: Arc<AtomicUsize>,
        }
        impl MountedVolume for CountedVol {
            fn drive_letter(&self) -> DriveLetter {
                self.letter
            }
            fn unmount(self: Box<Self>) -> Result<(), MountError> {
                self.mask.fetch_and(!self.letter.bit(), Ordering::SeqCst);
                self.unmounts.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        struct CountedMounter(Arc<std::sync::atomic::AtomicU32>, Arc<AtomicUsize>);
        impl VolumeMounter for CountedMounter {
            fn mount(
                &self,
                letter: DriveLetter,
                _vfs: Arc<ArcDriveVfs>,
            ) -> Result<Box<dyn MountedVolume>, MountError> {
                self.0.fetch_or(letter.bit(), Ordering::SeqCst);
                Ok(Box::new(CountedVol {
                    letter,
                    mask: Arc::clone(&self.0),
                    unmounts: Arc::clone(&self.1),
                }))
            }
        }

        let tmp = tempfile::tempdir()?;
        let backend = Arc::new(LifecycleBackend {
            state: parking_lot::Mutex::new(ConnectionState::SignedOut { expired: false }),
            flushes: AtomicUsize::new(0),
            trash_sweeps: AtomicUsize::new(0),
        });
        let mask = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let unmounts = Arc::new(AtomicUsize::new(0));
        let mount = MountManager::new(
            ArcDriveVfs::new(Arc::new(shell_test_fakes::EmptyVfsBackend)),
            Arc::new(CountedMounter(Arc::clone(&mask), Arc::clone(&unmounts))),
            Arc::new(shell_test_fakes::FakeProbe(Arc::clone(&mask))),
        );

        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(25),
        );
        daemon.attach_mount_manager(mount);
        daemon.set_account_dir(tmp.path().to_path_buf());
        daemon.enable_auto_mount(Some('G'));

        assert_eq!(daemon.status().mounted_drive, None);

        *backend.state.lock() = ConnectionState::Connected {
            account_label: "@boot_user".to_owned(),
        };
        daemon.wake();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && daemon.status().mounted_drive.is_none() {
            std::thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(daemon.status().mounted_drive.as_deref(), Some(r"G:\"));
        // The automatic mount never rewrites the persisted preference...
        assert_eq!(load_configured_drive_letter(tmp.path(), None), None);
        // ...only an explicit user choice does, and it remounts on the new letter.
        daemon
            .set_drive_letter(Some('H'))
            .map_err(io::Error::other)?;
        assert_eq!(daemon.status().mounted_drive.as_deref(), Some(r"H:\"));
        assert_eq!(load_configured_drive_letter(tmp.path(), None), Some('H'));

        let ep = unique_endpoint("graceful_stop_unmount")?;
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;
        let trash_before = backend.trash_sweeps.load(Ordering::SeqCst);

        assert_eq!(
            graceful_stop_daemon(&ep.endpoint, Duration::from_secs(3))?,
            StopOutcome::Stopped
        );
        let _ = handle.join();
        assert_eq!(unmounts.load(Ordering::SeqCst), 2);
        assert_eq!(backend.flushes.load(Ordering::SeqCst), 1);
        assert_eq!(backend.trash_sweeps.load(Ordering::SeqCst), trash_before);
        assert!(daemon.is_shutting_down());
        Ok(())
    }

    #[test]
    fn failed_auto_mount_is_attempted_once_per_session_without_error_spam() -> io::Result<()> {
        use crate::mount::{DriveLetter, MountError, MountManager, MountedVolume, VolumeMounter};
        use crate::vfs::ArcDriveVfs;

        struct FailingMounter(Arc<AtomicUsize>);
        impl VolumeMounter for FailingMounter {
            fn mount(
                &self,
                _letter: DriveLetter,
                _vfs: Arc<ArcDriveVfs>,
            ) -> Result<Box<dyn MountedVolume>, MountError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(MountError::DriverUnavailable("WinFsp missing".to_owned()))
            }
        }

        let tmp = tempfile::tempdir()?;
        let backend = Arc::new(LifecycleBackend {
            state: parking_lot::Mutex::new(ConnectionState::Connected {
                account_label: "@boot_user".to_owned(),
            }),
            flushes: AtomicUsize::new(0),
            trash_sweeps: AtomicUsize::new(0),
        });
        let attempts = Arc::new(AtomicUsize::new(0));
        let mask = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mount = MountManager::new(
            ArcDriveVfs::new(Arc::new(shell_test_fakes::EmptyVfsBackend)),
            Arc::new(FailingMounter(Arc::clone(&attempts))),
            Arc::new(shell_test_fakes::FakeProbe(mask)),
        );
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(10),
        );
        daemon.attach_mount_manager(mount);
        daemon.set_account_dir(tmp.path().to_path_buf());
        daemon.enable_auto_mount(Some('G'));
        for _ in 0..20 {
            daemon.wake();
            std::thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(daemon.error_logs().len(), 1);
        daemon.shutdown(Duration::from_secs(1));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end auth, mkdir, and streaming upload IPC test"
    )]
    fn tg_ipc_auth_mkdir_and_streaming_upload_roundtrip() -> io::Result<()> {
        use std::sync::atomic::AtomicU64;

        use arke_remote::tg::{QueueStepOutcome, TelegramDrive, TelegramDriveConfig};
        use arke_remote::tg_ffi::{AuthState, MockTdJson, TdClientConfig, UploadProgressObserver};
        use arke_remote::tg_store::{CollisionPolicy, EnqueueUpload};

        struct RecordingObserver(AtomicU64, AtomicBool);
        impl UploadProgressObserver for RecordingObserver {
            fn on_progress(&self, uploaded: u64, _total: u64) {
                self.0.store(uploaded, Ordering::SeqCst);
            }
            fn is_cancelled(&self) -> bool {
                self.1.load(Ordering::SeqCst)
            }
        }

        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTdJson::new());
        let auth_phase = Arc::new(parking_lot::Mutex::new(0u8));
        let phase_ref = Arc::clone(&auth_phase);
        mock.set_handler(Arc::new(move |req| {
            let extra = req["@extra"].clone();
            let ty = req["@type"].as_str().unwrap_or("");
            let mut p = phase_ref.lock();
            let reply = match ty {
                "setTdlibParameters" | "setAuthenticationPhoneNumber" | "checkAuthenticationCode" => {
                    *p = (*p + 1).min(3);
                    serde_json::json!({ "@type": "ok", "@extra": extra })
                }
                "getAuthorizationState" => match *p {
                    0 => serde_json::json!({ "@type": "authorizationStateWaitTdlibParameters", "@extra": extra }),
                    1 => serde_json::json!({ "@type": "authorizationStateWaitPhoneNumber", "@extra": extra }),
                    2 => serde_json::json!({ "@type": "authorizationStateWaitCode", "@extra": extra }),
                    _ => serde_json::json!({ "@type": "authorizationStateReady", "@extra": extra }),
                },
                "getMe" => serde_json::json!({
                    "@type": "user", "@extra": extra, "id": 11,
                    "first_name": "Nehal", "last_name": "", "is_premium": false
                }),
                "getChats" => serde_json::json!({ "@type": "chats", "@extra": extra, "chat_ids": [-100555] }),
                "getChat" => serde_json::json!({
                    "@type": "chat", "@extra": extra, "id": -100555, "title": "ARC Drive",
                    "type": { "@type": "chatTypeSupergroup", "supergroup_id": 555, "is_channel": true }
                }),
                "getSupergroupFullInfo" => serde_json::json!({
                    "@type": "supergroupFullInfo", "@extra": extra,
                    "description": "ARC Drive [arc-drive:v1]"
                }),
                "getChatPinnedMessage" => serde_json::json!({ "@type": "error", "@extra": extra, "code": 404, "message": "Not Found" }),
                "sendMessage" => {
                    let is_doc = req["input_message_content"]["@type"] == "inputMessageDocument";
                    serde_json::json!({
                        "@type": "message", "@extra": extra, "id": 701, "chat_id": -100555, "date": 1_760_000_000,
                        "content": if is_doc {
                            serde_json::json!({
                                "@type": "messageDocument",
                                "document": {
                                    "@type": "document",
                                    "file_name": "hello.txt",
                                    "mime_type": "text/plain",
                                    "document": {
                                        "@type": "file", "id": 1, "size": 5, "expected_size": 5,
                                        "local": { "@type": "localFile", "is_downloading_completed": false },
                                        "remote": { "@type": "remoteFile", "id": "rf_1", "unique_id": "ru_1", "is_uploading_completed": true, "uploaded_size": 5 }
                                    }
                                },
                                "caption": { "@type": "formattedText", "text": "" }
                            })
                        } else {
                            serde_json::json!({ "@type": "messageText", "text": { "@type": "formattedText", "text": "{}" } })
                        }
                    })
                }
                _ => serde_json::json!({ "@type": "ok", "@extra": extra }),
            };
            vec![reply]
        }));

        let drive = Arc::new(
            TelegramDrive::with_transport(
                mock,
                TdClientConfig {
                    request_timeout: Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .map_err(io::Error::other)?,
        );
        let ep = unique_endpoint("tg_ipc_roundtrip")?;
        let backend = TestBackend::new(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        daemon.attach_telegram_drive(Arc::clone(&drive));
        let server = IpcServer::new(Arc::clone(&daemon), &ep.endpoint);
        let handle = server.spawn_run()?;

        let mut client = SyncClient::connect(&ep.endpoint, Duration::from_secs(2))?;
        assert_eq!(
            client.tg_init_tdlib().map_err(io::Error::other)?.auth_state,
            AuthState::WaitPhoneNumber
        );
        assert!(matches!(
            client
                .tg_submit_phone_number("+1555")
                .map_err(io::Error::other)?
                .auth_state,
            AuthState::WaitCode { .. }
        ));
        assert_eq!(
            client
                .tg_submit_auth_code("12345")
                .map_err(io::Error::other)?
                .auth_state,
            AuthState::Ready
        );

        client
            .tg_mkdir("/Docs", 1_760_000_000_000)
            .map_err(io::Error::other)?;
        assert!(
            drive
                .stat_node("/Docs")
                .map_err(io::Error::other)?
                .is_some()
        );

        let src = tmp.path().join("hello.txt");
        std::fs::write(&src, b"hello")?;
        let job = drive
            .enqueue_upload(EnqueueUpload {
                local_source_path: src,
                target_drive_path: "/Docs/hello.txt".to_owned(),
                collision_policy: CollisionPolicy::Replace,
                is_live_edit: false,
            })
            .map_err(io::Error::other)?;
        let obs = RecordingObserver(AtomicU64::new(0), AtomicBool::new(false));
        let step = client
            .tg_process_upload_job(job.id, Some(&obs), || {})
            .map_err(io::Error::other)?;
        assert!(matches!(step, QueueStepOutcome::Uploaded { .. }));

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
        Ok(())
    }
}
