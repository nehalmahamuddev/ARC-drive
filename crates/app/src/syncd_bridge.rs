//! Platform-neutral IPC client bridge connecting `arke.exe` to the standalone `arke-syncd`
//! background sync daemon.
//!
//! Closing or restarting `arke.exe` calls [`SyncDaemonBridge::detach`], which stops the local
//! subscriber loop cleanly without sending `Shutdown` to `arke-syncd` so the daemon, active ARC
//! Drive session, and `Upload Queue` continue running uninterrupted.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arke_syncd::client::{
    DEFAULT_CONNECT_TIMEOUT, SubscriptionMessage, SyncClient, default_endpoint,
};
use arke_syncd::proto::{
    DaemonEvent, DaemonStatus, ErrorLogEntry, MassDeleteDecision, SyncFolderConfig,
};
use gpui::{App, AppContext as _, Context, Entity};
use parking_lot::Mutex;

/// Delay between reconnect attempts when `arke-syncd` is not running yet.
const RECONNECT_DELAY: Duration = Duration::from_secs(3);
/// Short poll slice used while sleeping between reconnect attempts so detach exits promptly.
const DETACH_POLL_SLICE: Duration = Duration::from_millis(100);

/// Reactive GPUI entity tracking the live status and Error Logs reported by `arke-syncd`.
pub(crate) struct SyncDaemonStore {
    connected: bool,
    status: Option<Arc<DaemonStatus>>,
    error_logs: Arc<[ErrorLogEntry]>,
    revision: u64,
}

impl SyncDaemonStore {
    fn new() -> Self {
        Self {
            connected: false,
            status: None,
            error_logs: Arc::from([]),
            revision: 0,
        }
    }

    /// Returns `true` when the IPC subscription to `arke-syncd` is currently connected.
    pub(crate) const fn is_connected(&self) -> bool {
        self.connected
    }

    /// Returns the most recent live [`DaemonStatus`] received from `arke-syncd`, if connected.
    pub(crate) fn status(&self) -> Option<&DaemonStatus> {
        self.status.as_deref()
    }

    /// Returns a cheap shared handle to the latest [`DaemonStatus`] without cloning inner lists.
    pub(crate) fn status_arc(&self) -> Option<Arc<DaemonStatus>> {
        self.status.as_ref().map(Arc::clone)
    }

    /// Returns a cheap shared handle to the latest daemon Error Logs (newest-first).
    pub(crate) fn error_logs_arc(&self) -> Arc<[ErrorLogEntry]> {
        Arc::clone(&self.error_logs)
    }

    fn apply_update(&mut self, update: BridgeUpdate, cx: &mut Context<Self>) {
        let changed = match update {
            BridgeUpdate::Status(next) => {
                let diff = !self.connected || self.status.as_deref() != Some(&next);
                self.connected = true;
                self.status = Some(Arc::new(next));
                diff
            }
            BridgeUpdate::ErrorLogs(logs) => {
                let diff = self.error_logs.as_ref() != logs.as_slice();
                self.error_logs = Arc::from(logs);
                diff
            }
            BridgeUpdate::Disconnected => {
                let diff = self.connected || !self.error_logs.is_empty() || self.status.is_some();
                self.connected = false;
                self.status = None;
                self.error_logs = Arc::from([]);
                diff
            }
        };
        if changed {
            self.revision = self.revision.saturating_add(1);
            cx.notify();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BridgeUpdate {
    Status(DaemonStatus),
    ErrorLogs(Vec<ErrorLogEntry>),
    Disconnected,
}

/// Non-blocking IPC handle owned by [`crate::tg_bridge::TgRuntime`].
pub(crate) struct SyncDaemonBridge {
    endpoint: String,
    store: Entity<SyncDaemonStore>,
    detached: Arc<AtomicBool>,
}

impl SyncDaemonBridge {
    /// Initializes the bridge against the default `arke-syncd` endpoint and forwards live daemon
    /// status updates into `on_status` on the GPUI foreground thread.
    pub(crate) fn init(
        cx: &mut App,
        mut on_status: impl FnMut(&DaemonStatus, &mut App) + 'static,
    ) -> Self {
        Self::init_for_endpoint(default_endpoint(), cx, move |status, cx| {
            on_status(status, cx);
        })
    }

    /// Initializes the bridge against an explicit IPC `endpoint`.
    pub(crate) fn init_for_endpoint(
        endpoint: String,
        cx: &mut App,
        mut on_status: impl FnMut(&DaemonStatus, &mut App) + 'static,
    ) -> Self {
        let store = cx.new(|_| SyncDaemonStore::new());
        let detached = Arc::new(AtomicBool::new(false));
        let latest = Arc::new(Mutex::new(None));
        let (tx, rx) = flume::unbounded::<BridgeUpdate>();

        let store_for_task = store.clone();
        cx.spawn(async move |cx| {
            while let Ok(update) = rx.recv_async().await {
                cx.update(|cx| {
                    if let BridgeUpdate::Status(ref status) = update {
                        on_status(status, cx);
                    }
                    store_for_task.update(cx, |entity, cx| entity.apply_update(update, cx));
                });
            }
        })
        .detach();

        let worker_endpoint = endpoint.clone();
        let worker_detached = Arc::clone(&detached);
        crate::explorer::spawn_thread("syncd-ipc-sub", move || {
            run_subscription_loop(&worker_endpoint, &worker_detached, &latest, &tx);
        });

        Self {
            endpoint,
            store,
            detached,
        }
    }

    /// Returns the reactive [`SyncDaemonStore`] entity updated live by the subscription loop.
    pub(crate) fn store(&self) -> Entity<SyncDaemonStore> {
        self.store.clone()
    }

    /// Globally pauses or resumes `arke-syncd` background sync over IPC off the UI thread.
    pub(crate) fn set_paused(&self, paused: bool) {
        self.send_ipc("syncd-ipc-pause", "pause_resume", move |c| {
            if paused { c.pause() } else { c.resume() }
        });
    }

    /// Retries or resolves an actionable Error Log entry by `id` via `arke-syncd`.
    pub(crate) fn retry_error_log(&self, id: u64) {
        self.send_ipc("syncd-ipc-retry-error", "retry_error_log", move |c| {
            c.retry_error_log(id)
        });
    }

    /// Clears a single Error Log entry by `id`, or all entries when `id` is `None`.
    pub(crate) fn clear_error_log(&self, id: Option<u64>) {
        self.send_ipc("syncd-ipc-clear-error", "clear_error_log", move |c| {
            c.clear_error_log(id)
        });
    }

    /// Sends an updated `Content Cache` byte budget to `arke-syncd` off the UI thread.
    pub(crate) fn set_cache_budget(&self, max_bytes: u64) {
        self.send_ipc("syncd-ipc-cache-budget", "set_cache_budget", move |c| {
            c.set_cache_budget(max_bytes)
        });
    }

    /// Requests `arke-syncd` to mount or cleanly remount ARC Drive on `letter` (`None` = auto).
    pub(crate) fn set_drive_letter(&self, letter: Option<char>) {
        self.send_ipc("syncd-ipc-drive-letter", "set_drive_letter", move |c| {
            c.set_drive_letter(letter)
        });
    }

    /// Pushes configured selective local sync folders and global ignore patterns to `arke-syncd`.
    pub(crate) fn set_sync_folders(
        &self,
        folders: Vec<SyncFolderConfig>,
        exclude_patterns: Vec<String>,
    ) {
        self.send_ipc("syncd-ipc-sync-folders", "set_sync_folders", move |c| {
            c.set_sync_folders(folders, exclude_patterns)
        });
    }

    /// Sends an explicit user approval or rejection/restore decision for a pending mass-delete
    /// confirmation alert to `arke-syncd` off the UI thread.
    pub(crate) fn resolve_mass_delete(&self, alert_id: u64, decision: MassDeleteDecision) {
        self.send_ipc("syncd-ipc-resolve-alert", "resolve_mass_delete", move |c| {
            c.resolve_mass_delete(alert_id, decision)
        });
    }

    /// Invokes Smart Sync `Free up space` for a local sync folder or ARC Drive path via `arke-syncd`.
    pub(crate) fn free_up_space(&self, path: String) {
        self.send_ipc("syncd-ipc-free-up-space", "free_up_space", move |c| {
            c.free_up_space(&path)
        });
    }

    /// Invokes `Pin to device` for a file or folder (hydrating and pinning it in `Content Cache`)
    /// via `arke-syncd`.
    pub(crate) fn pin_to_device(&self, path: String) {
        self.send_ipc("syncd-ipc-pin-to-device", "pin_to_device", move |c| {
            c.pin_to_device(&path)
        });
    }

    /// Runs Smart Sync (`Free up space` or `Pin to device`) for one or more paths off the UI
    /// thread, invoking `on_error` with the daemon's user-facing diagnostic if any path fails.
    pub(crate) fn run_smart_sync_paths(
        &self,
        paths: Vec<String>,
        free_up_space: bool,
        on_error: impl FnOnce(String) + Send + 'static,
    ) {
        let endpoint = self.endpoint.clone();
        crate::explorer::spawn_thread("syncd-ipc-smart-sync", move || {
            let result =
                SyncClient::connect(&endpoint, DEFAULT_CONNECT_TIMEOUT).and_then(|mut client| {
                    for path in &paths {
                        if free_up_space {
                            client.free_up_space(path)?;
                        } else {
                            client.pin_to_device(path)?;
                        }
                    }
                    Ok(())
                });
            if let Err(err) = result {
                log::warn!("arke-syncd smart sync failed: {err}");
                on_error(err.to_string());
            }
        });
    }

    fn send_ipc(
        &self,
        thread_name: &'static str,
        op_name: &'static str,
        call: impl FnOnce(&mut SyncClient) -> std::io::Result<()> + Send + 'static,
    ) {
        let endpoint = self.endpoint.clone();
        crate::explorer::spawn_thread(thread_name, move || {
            if let Err(err) = SyncClient::connect(&endpoint, DEFAULT_CONNECT_TIMEOUT)
                .and_then(|mut client| call(&mut client))
            {
                log::warn!("arke-syncd {op_name} failed: {err}");
            }
        });
    }

    /// Detaches `arke.exe` cleanly on window/app exit without stopping `arke-syncd`.
    pub(crate) fn detach(&self) {
        self.detached.store(true, Ordering::SeqCst);
    }
}

fn run_subscription_loop(
    endpoint: &str,
    detached: &AtomicBool,
    latest: &Mutex<Option<DaemonStatus>>,
    tx: &flume::Sender<BridgeUpdate>,
) {
    while !detached.load(Ordering::SeqCst) {
        match SyncClient::connect(endpoint, Duration::from_millis(500))
            .and_then(SyncClient::subscribe)
        {
            Ok(mut sub) => {
                let mut synced_error_rev: Option<u64> = None;
                while !detached.load(Ordering::SeqCst) {
                    match sub.next_message() {
                        Ok(SubscriptionMessage::Event(DaemonEvent::StatusChanged(status))) => {
                            let err_count = status.error_log_count;
                            let err_rev = status.error_log_revision;
                            *latest.lock() = Some(status.clone());
                            if tx.send(BridgeUpdate::Status(status)).is_err() {
                                return;
                            }
                            if synced_error_rev != Some(err_rev) {
                                if err_count == 0 {
                                    synced_error_rev = Some(err_rev);
                                    if tx.send(BridgeUpdate::ErrorLogs(Vec::new())).is_err() {
                                        return;
                                    }
                                } else if let Ok(logs) =
                                    SyncClient::connect(endpoint, DEFAULT_CONNECT_TIMEOUT)
                                        .and_then(|mut c| c.error_logs())
                                {
                                    synced_error_rev = Some(err_rev);
                                    if tx.send(BridgeUpdate::ErrorLogs(logs)).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        Ok(SubscriptionMessage::Ping) => {
                            // Keepalive tick gives us a clean chance to re-check `detached`.
                        }
                        Ok(SubscriptionMessage::Event(DaemonEvent::ShuttingDown)) | Err(_) => {
                            let _ = tx.send(BridgeUpdate::Disconnected);
                            break;
                        }
                    }
                }
            }
            Err(_) => {
                let _ = tx.send(BridgeUpdate::Disconnected);
            }
        }
        sleep_interruptible(RECONNECT_DELAY, detached);
    }
}

fn sleep_interruptible(total: Duration, detached: &AtomicBool) {
    let mut waited = Duration::ZERO;
    while waited < total && !detached.load(Ordering::SeqCst) {
        let step = DETACH_POLL_SLICE.min(total.saturating_sub(waited));
        std::thread::sleep(step);
        waited += step;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use arke_syncd::client::SyncClient;
    use arke_syncd::daemon::{SyncBackend, SyncDaemon, SyncError, TickOutcome};
    use arke_syncd::proto::ConnectionState;
    use arke_syncd::server::IpcServer;
    use parking_lot::Mutex;

    use super::*;

    struct StubBackend {
        pending: AtomicU64,
    }

    impl SyncBackend for StubBackend {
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
            Ok(())
        }
    }

    #[test]
    fn app_bridge_subscription_survives_detach_and_reconnect_reflects_live_state() {
        #[cfg(not(windows))]
        let _dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let pipe = format!(r"\\.\pipe\arke-app-syncd-bridge-{}", std::process::id());
        #[cfg(not(windows))]
        let pipe = _dir.path().join("bridge.sock").display().to_string();

        let backend = Arc::new(StubBackend {
            pending: AtomicU64::new(5),
        });
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let server = IpcServer::new(Arc::clone(&daemon), &pipe);
        let handle = server.spawn_run().unwrap();

        // First simulated arke.exe session subscribes, pauses via IPC, and detaches promptly.
        let detached1 = Arc::new(AtomicBool::new(false));
        let latest1 = Arc::new(Mutex::new(None));
        let (tx1, rx1) = flume::unbounded();
        let p1 = pipe.clone();
        let d1 = Arc::clone(&detached1);
        let l1 = Arc::clone(&latest1);
        let sub1 = std::thread::spawn(move || run_subscription_loop(&p1, &d1, &l1, &tx1));

        let initial = rx1.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(initial, BridgeUpdate::Status(s) if !s.paused && s.pending_uploads == 5));

        SyncClient::connect(&pipe, Duration::from_secs(2))
            .unwrap()
            .pause()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_paused = false;
        while Instant::now() < deadline {
            if let Ok(BridgeUpdate::Status(s)) = rx1.recv_timeout(Duration::from_millis(100))
                && s.paused
            {
                saw_paused = true;
                break;
            }
        }
        assert!(saw_paused);

        // Detach (simulates closing arke.exe): subscriber exits promptly on Ping without stopping daemon.
        detached1.store(true, Ordering::SeqCst);
        drop(rx1);
        sub1.join().unwrap();
        assert!(!daemon.is_shutting_down());

        // Reconnect (simulates restarting arke.exe): immediately observes preserved paused + pending state.
        let status = SyncClient::connect(&pipe, Duration::from_secs(2))
            .unwrap()
            .status()
            .unwrap();
        assert!(status.paused);
        assert_eq!(status.pending_uploads, 5);

        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
    }

    #[test]
    fn app_bridge_syncs_error_logs_and_retry_resolution_live() {
        use arke_syncd::proto::{ErrorCategory, ErrorLogEntry};

        #[cfg(not(windows))]
        let _dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let pipe = format!(r"\\.\pipe\arke-app-syncd-errors-{}", std::process::id());
        #[cfg(not(windows))]
        let pipe = _dir.path().join("errors.sock").display().to_string();

        let backend = Arc::new(StubBackend {
            pending: AtomicU64::new(0),
        });
        let daemon = SyncDaemon::start_paused(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(40),
        );
        let err_id = daemon.record_error(ErrorLogEntry {
            id: 0,
            timestamp_ms: 1_700_000_000_000,
            category: ErrorCategory::SyncFailed,
            path: Some("/Docs/spec.md".to_owned()),
            message: "network error".to_owned(),
        });
        let server = IpcServer::new(Arc::clone(&daemon), &pipe);
        let handle = server.spawn_run().unwrap();

        let detached = Arc::new(AtomicBool::new(false));
        let latest = Arc::new(Mutex::new(None));
        let (tx, rx) = flume::unbounded();
        let p = pipe.clone();
        let d = Arc::clone(&detached);
        let l = Arc::clone(&latest);
        let sub = std::thread::spawn(move || run_subscription_loop(&p, &d, &l, &tx));

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_error_log = false;
        while Instant::now() < deadline {
            if let Ok(BridgeUpdate::ErrorLogs(logs)) = rx.recv_timeout(Duration::from_millis(100))
                && logs.iter().any(|e| e.id == err_id)
            {
                saw_error_log = true;
                break;
            }
        }
        assert!(
            saw_error_log,
            "bridge must stream recorded daemon error logs"
        );

        let mut ctrl = SyncClient::connect(&pipe, Duration::from_secs(2)).unwrap();
        ctrl.resume().unwrap();
        ctrl.retry_error_log(err_id).unwrap();

        let deadline2 = Instant::now() + Duration::from_secs(2);
        let mut saw_cleared = false;
        while Instant::now() < deadline2 {
            if let Ok(BridgeUpdate::ErrorLogs(logs)) = rx.recv_timeout(Duration::from_millis(100))
                && logs.is_empty()
            {
                saw_cleared = true;
                break;
            }
        }
        assert!(
            saw_cleared,
            "bridge must clear error logs after retry resolution"
        );

        detached.store(true, Ordering::SeqCst);
        drop(rx);
        sub.join().unwrap();
        server.stop();
        daemon.shutdown(Duration::from_secs(1));
        let _ = handle.join();
    }
}
