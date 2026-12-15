//! Live-edit file watcher and save-back coordinator for opened ARC Drive files (ADR-0005).
//!
//! When a user opens a `tg://` file from ARC Drive, [`crate::remote_shell::RemoteShell`] fetches
//! a writable copy into the bounded LRU `Content Cache` and registers it with
//! [`LiveEditWatcher`]. The watcher monitors the file's parent directory via
//! [`notify::RecommendedWatcher`] (so both in-place saves and atomic save-via-temp-rename editors
//! are detected), applies a 2–3 second debounce (`DEFAULT_DEBOUNCE`), verifies the file is no
//! longer locked by the external editor, checks that the SHA-256 content actually changed, and
//! enqueues a live-edit save-back (`TelegramDrive::enqueue_live_edit`) into the durable SQLite
//! `Upload Queue`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arke_remote::tg::TelegramDrive;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};

/// Production debounce duration after the last filesystem write event before save-back (ADR-0005:
/// 2–3 seconds).
pub(crate) const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(2500);

/// Delay before re-checking when an edited file is still locked by an external editor.
pub(crate) const DEFAULT_UNLOCK_RETRY: Duration = Duration::from_millis(250);

/// Polling granularity inside the watcher loop when debounced edits are pending.
const PENDING_POLL_TICK: Duration = Duration::from_millis(50);

/// Idle timeout when no edits are pending.
const IDLE_POLL_TICK: Duration = Duration::from_millis(500);

/// Ensures a cached file opened for editing is writable (clears any OS read-only flag).
pub(crate) fn ensure_writable(path: &Path) -> std::io::Result<()> {
    let meta = fs::metadata(path)?;
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "ADR-0005: opened Content Cache files must be writable for live-edit save-back"
        )]
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

/// Checks whether `path` is unlocked and safe to read for save-back.
///
/// Uses the platform's in-use probe (`platform::sys::file_in_use`) plus an open-for-read+write
/// check so files still held exclusively by external editors wait before enqueueing.
pub(crate) fn is_file_unlocked(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if crate::platform::sys::file_in_use(path) {
        return false;
    }
    OpenOptions::new().read(true).write(true).open(path).is_ok()
}

/// Computes the lowercase hex SHA-256 digest of a local file.
fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Normalizes a local path key for case-insensitive matching on Windows.
fn watch_key(path: &Path) -> String {
    arke_core::path::key(path)
}

/// Optional callback invoked after a debounced live-edit save-back is enqueued.
pub(crate) type EnqueuedHook = Arc<dyn Fn(&str) + Send + Sync>;

struct WatchedFile {
    local_path: PathBuf,
    target_drive_path: String,
    drive: Arc<TelegramDrive>,
    last_saved_sha256: Option<String>,
    pending_since: Option<Instant>,
    on_enqueued: Option<EnqueuedHook>,
}

enum ControlMsg {
    Watch(Box<WatchedFile>),
    #[cfg(test)]
    Stop(flume::Sender<()>),
}

/// Configuration for [`LiveEditWatcher`] (short timings are used in unit tests).
#[derive(Clone, Copy, Debug)]
pub(crate) struct LiveEditConfig {
    pub(crate) debounce: Duration,
    pub(crate) unlock_retry: Duration,
}

impl Default for LiveEditConfig {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_DEBOUNCE,
            unlock_retry: DEFAULT_UNLOCK_RETRY,
        }
    }
}

/// Watches opened ARC Drive `Content Cache` files and enqueues debounced live-edit save-backs
/// into the durable SQLite `Upload Queue` (ADR-0005).
pub(crate) struct LiveEditWatcher {
    control_tx: flume::Sender<ControlMsg>,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read by live-edit watcher tests")
    )]
    active_count: Arc<Mutex<usize>>,
}

impl LiveEditWatcher {
    /// Starts a live-edit watcher with the production 2.5 s debounce and unlock check.
    pub(crate) fn new() -> Self {
        Self::with_config(LiveEditConfig::default())
    }

    /// Starts a live-edit watcher with custom debounce/unlock timings (for deterministic tests).
    pub(crate) fn with_config(config: LiveEditConfig) -> Self {
        let (control_tx, control_rx) = flume::unbounded::<ControlMsg>();
        let active_count = Arc::new(Mutex::new(0usize));
        let count_ref = Arc::clone(&active_count);
        crate::explorer::spawn_thread("tg-live-edit", move || {
            run_watcher_loop(config, &control_rx, &count_ref);
        });
        Self {
            control_tx,
            active_count,
        }
    }

    /// Registers `local_path` (a writable copy in the `Content Cache`) to save edits back to
    /// `target_drive_path` on `drive`.
    pub(crate) fn watch_file(
        &self,
        local_path: PathBuf,
        target_drive_path: String,
        drive: Arc<TelegramDrive>,
    ) {
        self.watch_file_with_hook(local_path, target_drive_path, drive, None);
    }

    /// Variant of [`Self::watch_file`] accepting an optional callback invoked after a save-back
    /// job is enqueued (useful for tests and worker wakeups).
    pub(crate) fn watch_file_with_hook(
        &self,
        local_path: PathBuf,
        target_drive_path: String,
        drive: Arc<TelegramDrive>,
        on_enqueued: Option<EnqueuedHook>,
    ) {
        let initial_hash = file_sha256(&local_path).ok();
        let entry = WatchedFile {
            local_path,
            target_drive_path,
            drive,
            last_saved_sha256: initial_hash,
            pending_since: None,
            on_enqueued,
        };
        let _ = self.control_tx.send(ControlMsg::Watch(Box::new(entry)));
    }

    /// Number of files currently tracked by this watcher.
    #[cfg(test)]
    pub(crate) fn watched_count(&self) -> usize {
        *self.active_count.lock()
    }

    /// Cleanly stops the watcher thread in tests.
    #[cfg(test)]
    pub(crate) fn stop(&self) {
        let (tx, rx) = flume::bounded(1);
        if self.control_tx.send(ControlMsg::Stop(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

fn run_watcher_loop(
    config: LiveEditConfig,
    control_rx: &flume::Receiver<ControlMsg>,
    active_count: &Arc<Mutex<usize>>,
) {
    let (fs_tx, fs_rx) = flume::unbounded::<notify::Result<Event>>();
    let mut watcher: Option<RecommendedWatcher> = notify::recommended_watcher(move |res| {
        let _ = fs_tx.send(res);
    })
    .inspect_err(|err| log::warn!("ARC Drive live-edit watcher unavailable: {err}"))
    .ok();

    let mut watched_dirs: HashSet<String> = HashSet::new();
    let mut entries: HashMap<String, WatchedFile> = HashMap::new();

    loop {
        let has_pending = entries.values().any(|e| e.pending_since.is_some());
        let wait = if has_pending {
            config.debounce.min(PENDING_POLL_TICK)
        } else {
            IDLE_POLL_TICK
        };

        // Drain any control commands (new files to watch, or shutdown in tests).
        match control_rx.recv_timeout(wait) {
            Ok(msg) => {
                if handle_control_msg(
                    msg,
                    &mut watcher,
                    &mut watched_dirs,
                    &mut entries,
                    active_count,
                ) {
                    return;
                }
                while let Ok(more) = control_rx.try_recv() {
                    if handle_control_msg(
                        more,
                        &mut watcher,
                        &mut watched_dirs,
                        &mut entries,
                        active_count,
                    ) {
                        return;
                    }
                }
            }
            Err(flume::RecvTimeoutError::Timeout) => {}
            Err(flume::RecvTimeoutError::Disconnected) => return,
        }

        // Drain all queued filesystem notifications and reset debounce timers on matching files.
        let now = Instant::now();
        while let Ok(fs_event) = fs_rx.try_recv() {
            let Ok(event) = fs_event else {
                continue;
            };
            if !is_relevant_event(&event.kind) {
                continue;
            }
            for path in &event.paths {
                let key = watch_key(path);
                if let Some(entry) = entries.get_mut(&key) {
                    entry.pending_since = Some(now);
                }
            }
        }

        // Flush any watched files whose debounce window has elapsed and that are unlocked.
        let check_now = Instant::now();
        for entry in entries.values_mut() {
            let Some(since) = entry.pending_since else {
                continue;
            };
            if check_now.saturating_duration_since(since) < config.debounce {
                continue;
            }
            if !is_file_unlocked(&entry.local_path) {
                // Still held open by editor: retry after unlock_retry interval.
                let retry_back = config.debounce.saturating_sub(config.unlock_retry);
                entry.pending_since = Some(check_now.checked_sub(retry_back).unwrap_or(check_now));
                continue;
            }
            entry.pending_since = None;
            flush_live_edit_entry(entry);
        }
    }
}

fn handle_control_msg(
    msg: ControlMsg,
    watcher: &mut Option<RecommendedWatcher>,
    watched_dirs: &mut HashSet<String>,
    entries: &mut HashMap<String, WatchedFile>,
    active_count: &Arc<Mutex<usize>>,
) -> bool {
    match msg {
        ControlMsg::Watch(entry) => {
            if let Some(parent) = entry.local_path.parent() {
                let dir_key = watch_key(parent);
                if !watched_dirs.contains(&dir_key)
                    && let Some(w) = watcher.as_mut()
                {
                    if let Err(err) = w.watch(parent, RecursiveMode::NonRecursive) {
                        log::warn!(
                            "ARC Drive live-edit failed to watch {}: {err}",
                            parent.display()
                        );
                    } else {
                        watched_dirs.insert(dir_key);
                    }
                }
            }
            entries.insert(watch_key(&entry.local_path), *entry);
            *active_count.lock() = entries.len();
            false
        }
        #[cfg(test)]
        ControlMsg::Stop(done) => {
            let _ = done.send(());
            true
        }
    }
}

const fn is_relevant_event(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Modify(_) | EventKind::Create(_) | EventKind::Any
    )
}

fn flush_live_edit_entry(entry: &mut WatchedFile) {
    let Ok(new_hash) = file_sha256(&entry.local_path) else {
        return;
    };
    if entry.last_saved_sha256.as_deref() == Some(new_hash.as_str()) {
        return;
    }
    match entry
        .drive
        .enqueue_live_edit(&entry.local_path, &entry.target_drive_path)
    {
        Ok(_job) => {
            entry.last_saved_sha256 = Some(new_hash);
            if let Some(hook) = &entry.on_enqueued {
                hook(&entry.target_drive_path);
            }
        }
        Err(err) => {
            log::warn!(
                "ARC Drive failed to enqueue live-edit save-back for {}: {err}",
                entry.target_drive_path
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arke_remote::tg::{TelegramDrive, TelegramDriveConfig};
    use arke_remote::tg_ffi::{MockTdJson, TdClientConfig, TdJsonTransport};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_drive(account_dir: &Path) -> Arc<TelegramDrive> {
        let mock = Arc::new(MockTdJson::new());
        let mut cfg = TelegramDriveConfig::new(account_dir);
        cfg.sleep_on_flood_wait = false;
        Arc::new(
            TelegramDrive::with_transport(
                mock as Arc<dyn TdJsonTransport>,
                TdClientConfig {
                    request_timeout: Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                cfg,
            )
            .unwrap(),
        )
    }

    #[test]
    fn debounced_file_modification_enqueues_live_edit_save_back() {
        let tmp = tempfile::tempdir().unwrap();
        let drive = test_drive(&tmp.path().join("acct"));
        let edited_file = tmp.path().join("notes.txt");
        fs::write(&edited_file, b"original content").unwrap();

        let enqueued_count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&enqueued_count);

        let watcher = LiveEditWatcher::with_config(LiveEditConfig {
            debounce: Duration::from_millis(80),
            unlock_retry: Duration::from_millis(20),
        });
        watcher.watch_file_with_hook(
            edited_file.clone(),
            "/Docs/notes.txt".to_owned(),
            Arc::clone(&drive),
            Some(Arc::new(move |_| {
                count_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );

        // Wait briefly for the watcher thread to register the directory watch.
        let reg_deadline = Instant::now() + Duration::from_secs(2);
        while watcher.watched_count() == 0 && Instant::now() < reg_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(watcher.watched_count(), 1);

        // Perform two rapid edits within the debounce window — should coalesce into one save-back.
        fs::write(&edited_file, b"draft 1").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        fs::write(&edited_file, b"final edited content").unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while enqueued_count.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }

        assert_eq!(
            enqueued_count.load(Ordering::SeqCst),
            1,
            "rapid saves within debounce window should enqueue one live-edit save-back"
        );
        let jobs = drive.list_upload_queue(false).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].target_drive_path, "/Docs/notes.txt");
        assert!(jobs[0].is_live_edit);
        assert_eq!(
            jobs[0].collision_policy,
            arke_remote::tg_store::CollisionPolicy::Replace
        );

        watcher.stop();
    }

    #[test]
    fn unchanged_file_content_does_not_enqueue_redundant_save_back() {
        let tmp = tempfile::tempdir().unwrap();
        let drive = test_drive(&tmp.path().join("acct"));
        let file = tmp.path().join("same.txt");
        fs::write(&file, b"identical bytes").unwrap();

        let watcher = LiveEditWatcher::with_config(LiveEditConfig {
            debounce: Duration::from_millis(60),
            unlock_retry: Duration::from_millis(20),
        });
        watcher.watch_file(file.clone(), "/same.txt".to_owned(), Arc::clone(&drive));

        let reg_deadline = Instant::now() + Duration::from_secs(2);
        while watcher.watched_count() == 0 && Instant::now() < reg_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        // Rewrite identical bytes: SHA-256 matches, so no upload should be enqueued.
        fs::write(&file, b"identical bytes").unwrap();
        std::thread::sleep(Duration::from_millis(220));

        assert_eq!(drive.pending_uploads_count().unwrap(), 0);
        watcher.stop();
    }

    #[test]
    fn ensure_writable_clears_readonly_attribute() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ro.txt");
        fs::write(&path, b"readonly").unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).unwrap();
        assert!(fs::metadata(&path).unwrap().permissions().readonly());

        ensure_writable(&path).unwrap();
        assert!(!fs::metadata(&path).unwrap().permissions().readonly());
    }
}
