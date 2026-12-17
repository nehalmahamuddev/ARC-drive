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
use arke_syncd::proto::{DaemonEvent, DaemonStatus, MassDeleteDecision, SyncFolderConfig};
use gpui::{App, AppContext as _, Context, Entity};
use parking_lot::Mutex;

/// Delay between reconnect attempts when `arke-syncd` is not running yet.
const RECONNECT_DELAY: Duration = Duration::from_secs(3);
/// Short poll slice used while sleeping between reconnect attempts so detach exits promptly.
const DETACH_POLL_SLICE: Duration = Duration::from_millis(100);

/// Reactive GPUI entity tracking the live status reported by `arke-syncd`.
pub(crate) struct SyncDaemonStore {
    connected: bool,
    status: Option<DaemonStatus>,
    revision: u64,
}

impl SyncDaemonStore {
    const fn new() -> Self {
        Self {
            connected: false,
            status: None,
            revision: 0,
        }
    }

    /// Returns `true` when the IPC subscription to `arke-syncd` is currently connected.
    pub(crate) const fn is_connected(&self) -> bool {
        self.connected
    }

    /// Returns the most recent live [`DaemonStatus`] received from `arke-syncd`, if connected.
    pub(crate) const fn status(&self) -> Option<&DaemonStatus> {
        self.status.as_ref()
    }

    fn apply_update(&mut self, update: BridgeUpdate, cx: &mut Context<Self>) {
        let changed = match update {
            BridgeUpdate::Status(next) => {
                let diff = !self.connected || self.status.as_ref() != Some(&next);
                self.connected = true;
                self.status = Some(next);
                diff
            }
            BridgeUpdate::Disconnected => {
                let diff = self.connected;
                self.connected = false;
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
                while !detached.load(Ordering::SeqCst) {
                    match sub.next_message() {
                        Ok(SubscriptionMessage::Event(DaemonEvent::StatusChanged(status))) => {
                            *latest.lock() = Some(status.clone());
                            if tx.send(BridgeUpdate::Status(status)).is_err() {
                                return;
                            }
                        }
                        Ok(SubscriptionMessage::Event(DaemonEvent::ShuttingDown)) => {
                            let _ = tx.send(BridgeUpdate::Disconnected);
                            break;
                        }
                        Ok(SubscriptionMessage::Ping) => {
                            // Keepalive tick gives us a clean chance to re-check `detached`.
                        }
                        Err(_) => {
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
}
