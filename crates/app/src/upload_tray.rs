//! Per-file ARC Drive upload tracker and Google Drive-style upload list rendered directly inside
//! the top-bar File Operations popover (`explorer/op_view.rs`).
//!
//! Architecture:
//! - Background upload threads push coarse lifecycle events (`Add`, `SetJobId`, `SetState`) over a
//!   lock-free `flume` channel, while hot-path TDLib `updateFile` byte progress writes directly
//!   into per-file `Arc<AtomicU64>` counters with zero locks and zero allocations.
//! - When no uploads are active, the foreground event task sleeps on `recv_async().await` (0% CPU,
//!   zero timers). While at least one upload is in flight, a lightweight `100ms` sampler computes
//!   smoothed EMA speed & ETA and notifies GPUI only when visible progress actually changed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use arke_core::NavKind;
use arke_core::format::format_size;
use arke_remote::UploadProgressObserver;
use arke_remote::tg::QueueStepOutcome;
use arke_remote::tg_store::{CollisionPolicy, EnqueueUpload};
use gpui::{
    AnyElement, App, ClickEvent, Context, Global, MouseButton, SharedString, Task, div, prelude::*,
    px, relative, svg,
};

use crate::a11y::A11yExt as _;
use crate::assets::Icon;
use crate::explorer::{Explorer, path_icon};
use crate::shell::OpProgress;
use crate::theme;
use crate::workspace::TooltipBelowExt as _;

/// Progress UI refresh interval while at least one upload is active (10 fps: smooth & lightweight).
const TICK_INTERVAL: Duration = Duration::from_millis(100);
/// Maximum completed/cancelled/failed rows retained before older finished rows drop.
const MAX_ITEMS: usize = 64;

/// Success badge color using the theme's signal token.
fn success_green() -> gpui::Rgba {
    theme::signal()
}

/// Global channel from background upload threads into GPUI's foreground [`UploadTrayStore`].
static EVENTS: OnceLock<flume::Sender<UploadEvent>> = OnceLock::new();
/// Monotonic per-file upload item ID generator.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Lifecycle state of one uploaded file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UploadItemState {
    /// Registered in the current batch, waiting for its turn.
    Queued,
    /// Computing SHA-256 hash & checking deduplication before network transfer.
    Preparing,
    /// Streaming bytes to Telegram via TDLib `sendMessage` / `updateFile`.
    Uploading,
    /// Successfully uploaded (or instantly deduplicated via SHA-256).
    Done { deduplicated: bool },
    /// Saved to the durable SQLite Upload Queue while offline.
    OfflineQueued,
    /// Cancelled by the user.
    Cancelled,
    /// Failed with a user-readable error summary.
    Failed(String),
}

impl UploadItemState {
    pub(crate) const fn is_active(&self) -> bool {
        matches!(self, Self::Queued | Self::Preparing | Self::Uploading)
    }
}

/// Snapshot of aggregate ARC Drive upload state for the top-bar progress ring button.
#[derive(Clone, Debug, Default)]
pub(crate) struct UploadSummary {
    pub(crate) total_items: usize,
    pub(crate) active_items: usize,
    pub(crate) finished_items: usize,
    pub(crate) overall_fraction: Option<f32>,
    pub(crate) speed_bps: u64,
    pub(crate) speed_text: Option<String>,
    /// `Some(true)` if an unseen upload failed, `Some(false)` if unseen finished ok.
    pub(crate) unseen: Option<bool>,
}

/// One file row tracked by [`UploadTrayStore`].
#[derive(Clone)]
pub(crate) struct UploadItem {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) local_path: PathBuf,
    /// Parent ARC Drive folder (`tg://drive` or `tg://drive/Photos`) for click-to-open.
    pub(crate) target_folder: PathBuf,
    /// Canonical Drive path inside ARC Drive (e.g. `"/Photos/img.jpg"`).
    pub(crate) target_drive_path: String,
    pub(crate) total_bytes: u64,
    /// Monotonic uploaded bytes written lock-free by TDLib `updateFile`.
    pub(crate) uploaded_bytes: Arc<AtomicU64>,
    /// Last byte count snapshotted on the foreground thread (for change detection).
    pub(crate) shown_bytes: u64,
    /// Per-file cancellation flag checked cooperatively during hashing and TDLib upload.
    pub(crate) cancel: Arc<AtomicBool>,
    /// Associated `OpCenter` operation progress, so the unified popover hides the redundant
    /// generic `"Copy N items"` row whenever these per-file upload rows represent it.
    pub(crate) op_progress: Option<Arc<OpProgress>>,
    pub(crate) state: UploadItemState,
    /// SQLite Upload Queue job ID (if enqueued), used for cancellation cleanup.
    pub(crate) job_id: Option<i64>,
    pub(crate) collision_policy: CollisionPolicy,
    /// Smoothed transfer speed in bytes/sec (exponential moving average).
    pub(crate) speed_bps: u64,
    last_sample: Option<(Instant, u64)>,
}

impl UploadItem {
    fn current_bytes(&self) -> u64 {
        match self.state {
            UploadItemState::Done { .. } => self.total_bytes,
            _ => self
                .uploaded_bytes
                .load(Ordering::Relaxed)
                .min(self.total_bytes),
        }
    }

    fn fraction(&self) -> f32 {
        match self.state {
            UploadItemState::Done { .. } => 1.0,
            UploadItemState::Uploading => {
                if self.total_bytes == 0 {
                    1.0
                } else {
                    (self.current_bytes() as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
                }
            }
            _ => 0.0,
        }
    }

    fn percent(&self) -> u8 {
        match self.state {
            UploadItemState::Done { .. } => 100,
            UploadItemState::Uploading => {
                if self.total_bytes == 0 {
                    100
                } else {
                    let bytes = self.current_bytes();
                    if bytes >= self.total_bytes {
                        100
                    } else {
                        // Never show 100% until TDLib confirms `updateMessageSendSucceeded`.
                        ((bytes.saturating_mul(100)) / self.total_bytes).min(99) as u8
                    }
                }
            }
            _ => 0,
        }
    }

    /// Refreshes `shown_bytes` and smoothed speed; returns `true` if UI-visible state changed.
    fn sample_progress(&mut self, now: Instant) -> bool {
        if self.state != UploadItemState::Uploading {
            return false;
        }
        let bytes = self.current_bytes();
        let prev_shown = self.shown_bytes;
        let prev_speed = self.speed_bps;
        self.shown_bytes = bytes;

        if let Some((prev_at, prev_bytes)) = self.last_sample {
            let dt = now.saturating_duration_since(prev_at).as_secs_f64();
            if dt >= 0.25 {
                let delta = bytes.saturating_sub(prev_bytes) as f64;
                let instant_bps = (delta / dt).max(0.0) as u64;
                self.speed_bps = if self.speed_bps == 0 {
                    instant_bps
                } else {
                    // 35% new sample, 65% prior EMA for steady, flicker-free speed readout.
                    (self.speed_bps * 65 + instant_bps * 35) / 100
                };
                self.last_sample = Some((now, bytes));
            }
        } else {
            self.last_sample = Some((now, bytes));
        }

        bytes != prev_shown || self.speed_bps != prev_speed
    }

    fn eta_text(&self) -> Option<String> {
        if self.state != UploadItemState::Uploading || self.speed_bps < 1024 {
            return None;
        }
        let remaining = self.total_bytes.saturating_sub(self.current_bytes());
        if remaining == 0 {
            return None;
        }
        let secs = remaining / self.speed_bps.max(1);
        Some(format_eta(secs))
    }
}

enum UploadEvent {
    Add(UploadItem),
    SetJobId { id: u64, job_id: i64 },
    SetState { id: u64, state: UploadItemState },
}

/// Thread-safe handle returned by [`register_upload`] and passed into TDLib's upload pipeline.
///
/// Implements [`UploadProgressObserver`] so TDLib's `updateFile` handler writes uploaded bytes
/// directly into both the per-file atomic counter and the overarching [`OpProgress`].
pub(crate) struct UploadHandle {
    id: u64,
    total_bytes: u64,
    uploaded_bytes: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    op_progress: Option<Arc<OpProgress>>,
    op_reported: AtomicU64,
}

impl UploadHandle {
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
            || self
                .op_progress
                .as_ref()
                .is_some_and(|p| p.cancel.load(Ordering::Relaxed))
    }

    pub(crate) fn set_job_id(&self, job_id: i64) {
        send_event(UploadEvent::SetJobId {
            id: self.id,
            job_id,
        });
    }

    pub(crate) fn mark_preparing(&self) {
        send_event(UploadEvent::SetState {
            id: self.id,
            state: UploadItemState::Preparing,
        });
    }

    pub(crate) fn mark_uploading(&self) {
        send_event(UploadEvent::SetState {
            id: self.id,
            state: UploadItemState::Uploading,
        });
    }

    pub(crate) fn mark_done(&self, deduplicated: bool) {
        self.report_bytes(self.total_bytes);
        send_event(UploadEvent::SetState {
            id: self.id,
            state: UploadItemState::Done { deduplicated },
        });
    }

    pub(crate) fn mark_offline_queued(&self) {
        send_event(UploadEvent::SetState {
            id: self.id,
            state: UploadItemState::OfflineQueued,
        });
    }

    pub(crate) fn mark_cancelled(&self) {
        send_event(UploadEvent::SetState {
            id: self.id,
            state: UploadItemState::Cancelled,
        });
    }

    pub(crate) fn mark_failed(&self, error: String) {
        send_event(UploadEvent::SetState {
            id: self.id,
            state: UploadItemState::Failed(error),
        });
    }

    fn report_bytes(&self, uploaded: u64) {
        let clamped = uploaded.min(self.total_bytes);
        self.uploaded_bytes.fetch_max(clamped, Ordering::Relaxed);
        if let Some(op) = &self.op_progress {
            let prev = self.op_reported.fetch_max(clamped, Ordering::Relaxed);
            if clamped > prev {
                let delta = clamped - prev;
                op.bytes.fetch_add(delta, Ordering::Relaxed);
                op.work_done.fetch_add(delta, Ordering::Relaxed);
            }
        }
    }
}

impl UploadProgressObserver for UploadHandle {
    fn on_progress(&self, uploaded: u64, _total: u64) {
        self.report_bytes(uploaded);
    }

    fn is_cancelled(&self) -> bool {
        if let Some(op) = &self.op_progress {
            op.wait_if_paused();
        }
        Self::is_cancelled(self)
    }
}

/// Registers a file upload in [`UploadTrayStore`] from any thread.
pub(crate) fn register_upload(
    local_path: PathBuf,
    target_folder: PathBuf,
    target_drive_path: String,
    total_bytes: u64,
    collision_policy: CollisionPolicy,
    op_progress: Option<Arc<OpProgress>>,
) -> UploadHandle {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let name = target_drive_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            local_path
                .file_name()
                .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned())
        });
    let uploaded_bytes = Arc::new(AtomicU64::new(0));
    let cancel = Arc::new(AtomicBool::new(false));
    let item = UploadItem {
        id,
        name,
        local_path,
        target_folder,
        target_drive_path,
        total_bytes,
        uploaded_bytes: Arc::clone(&uploaded_bytes),
        cancel: Arc::clone(&cancel),
        op_progress: op_progress.clone(),
        shown_bytes: 0,
        state: UploadItemState::Queued,
        job_id: None,
        collision_policy,
        speed_bps: 0,
        last_sample: None,
    };
    send_event(UploadEvent::Add(item));
    UploadHandle {
        id,
        total_bytes,
        uploaded_bytes,
        cancel,
        op_progress,
        op_reported: AtomicU64::new(0),
    }
}

fn send_event(event: UploadEvent) {
    if let Some(tx) = EVENTS.get() {
        let _ = tx.send(event);
    }
}

/// App-wide GPUI global holding per-file ARC Drive upload state (observed via `Stores::UPLOADS`).
#[derive(Default)]
pub(crate) struct UploadTrayStore {
    pub(crate) items: Vec<UploadItem>,
    /// Unseen completion indicator for the top-bar button (`Some(true)` = any failed).
    unseen: Option<bool>,
    ticker: Option<Task<()>>,
}

impl Global for UploadTrayStore {}

impl UploadTrayStore {
    /// Initializes the foreground event receiver once at app startup.
    pub(crate) fn init(cx: &mut App) {
        if !cx.has_global::<Self>() {
            cx.set_global(Self::default());
        }
        let (tx, rx) = flume::unbounded::<UploadEvent>();
        if EVENTS.set(tx).is_ok() {
            cx.spawn(async move |cx| {
                while let Ok(first) = rx.recv_async().await {
                    let mut batch = vec![first];
                    while let Ok(more) = rx.try_recv() {
                        batch.push(more);
                    }
                    cx.update(|cx| {
                        Self::apply_events(batch, cx);
                    });
                }
            })
            .detach();
        }
    }

    /// True while at least one ARC Drive upload is queued, preparing, or actively transferring.
    pub(crate) fn has_active(cx: &App) -> bool {
        cx.try_global::<Self>()
            .is_some_and(|s| s.items.iter().any(|i| i.state.is_active()))
    }

    /// True if `progress` belongs to an `OpCenter` job already represented by per-file upload rows.
    pub(crate) fn covers_op(progress: &Arc<OpProgress>, cx: &App) -> bool {
        cx.try_global::<Self>().is_some_and(|s| {
            s.items.iter().any(|item| {
                item.op_progress
                    .as_ref()
                    .is_some_and(|op| Arc::ptr_eq(op, progress))
            })
        })
    }

    /// Aggregate upload summary for the top-bar progress ring button and popover header.
    pub(crate) fn summary(cx: &App) -> UploadSummary {
        let Some(store) = cx.try_global::<Self>() else {
            return UploadSummary::default();
        };
        if store.items.is_empty() {
            return UploadSummary::default();
        }
        let active_items = store.items.iter().filter(|i| i.state.is_active()).count();
        let finished_items = store.items.len() - active_items;
        let total_bytes: u64 = store
            .items
            .iter()
            .filter(|i| !matches!(i.state, UploadItemState::Cancelled))
            .map(|i| i.total_bytes)
            .sum();
        let done_bytes: u64 = store
            .items
            .iter()
            .filter(|i| !matches!(i.state, UploadItemState::Cancelled))
            .map(UploadItem::current_bytes)
            .sum();
        let overall_fraction = (active_items > 0 && total_bytes > 0)
            .then(|| (done_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0) as f32);
        let total_speed: u64 = store
            .items
            .iter()
            .filter(|i| i.state == UploadItemState::Uploading)
            .map(|i| i.speed_bps)
            .sum();
        let speed_text =
            (active_items > 0 && total_speed >= 1024).then(|| format_speed(total_speed));
        UploadSummary {
            total_items: store.items.len(),
            active_items,
            finished_items,
            overall_fraction,
            speed_bps: if active_items > 0 { total_speed } else { 0 },
            speed_text,
            unseen: store.unseen,
        }
    }

    /// Clears the unseen completion dot when the user opens the File Operations popover.
    pub(crate) fn mark_seen(cx: &mut App) {
        if cx.try_global::<Self>().is_some_and(|s| s.unseen.is_some()) {
            cx.update_global::<Self, _>(|store, _| {
                store.unseen = None;
            });
        }
    }

    /// Removes all finished, cancelled, failed, or offline-queued upload rows.
    pub(crate) fn clear_finished(cx: &mut App) {
        if !cx.has_global::<Self>() {
            return;
        }
        cx.update_global::<Self, _>(|store, _| {
            store.items.retain(|i| i.state.is_active());
            store.unseen = None;
        });
    }

    fn apply_events(events: Vec<UploadEvent>, cx: &mut App) {
        let mut need_ticker = false;
        cx.update_global::<Self, _>(|store, _| {
            for event in events {
                match event {
                    UploadEvent::Add(item) => {
                        store.items.push(item);
                        while store.items.len() > MAX_ITEMS {
                            if let Some(pos) = store.items.iter().position(|i| !i.state.is_active())
                            {
                                store.items.remove(pos);
                            } else {
                                break;
                            }
                        }
                    }
                    UploadEvent::SetJobId { id, job_id } => {
                        if let Some(item) = store.items.iter_mut().find(|i| i.id == id) {
                            item.job_id = Some(job_id);
                        }
                    }
                    UploadEvent::SetState { id, state } => {
                        if let Some(item) = store.items.iter_mut().find(|i| i.id == id) {
                            if state == UploadItemState::Uploading {
                                item.last_sample = Some((Instant::now(), item.current_bytes()));
                                item.speed_bps = 0;
                            } else if !state.is_active() {
                                item.speed_bps = 0;
                                item.last_sample = None;
                            }
                            if matches!(state, UploadItemState::Done { .. }) {
                                item.shown_bytes = item.total_bytes;
                                store.unseen = Some(store.unseen.unwrap_or(false));
                            } else if matches!(state, UploadItemState::Failed(_)) {
                                store.unseen = Some(true);
                            }
                            item.state = state;
                        }
                    }
                }
            }
            need_ticker = store.items.iter().any(|i| i.state.is_active());
            if !need_ticker {
                store.ticker = None;
            }
        });
        if need_ticker {
            Self::ensure_ticker(cx);
        }
    }

    fn ensure_ticker(cx: &mut App) {
        let already_running = cx.try_global::<Self>().is_some_and(|s| s.ticker.is_some());
        if already_running {
            return;
        }
        let task = cx.spawn(async move |cx| {
            loop {
                cx.background_executor().timer(TICK_INTERVAL).await;
                let keep_going = cx.update(|cx| Self::tick(cx));
                if !keep_going {
                    break;
                }
            }
        });
        if cx.has_global::<Self>() {
            cx.global_mut::<Self>().ticker = Some(task);
        }
    }

    fn tick(cx: &mut App) -> bool {
        let now = Instant::now();
        let (still_active, changed) = {
            let Some(store) = cx.try_global::<Self>() else {
                return false;
            };
            let active = store.items.iter().any(|i| i.state.is_active());
            if !active {
                (false, false)
            } else {
                let any_delta = store.items.iter().any(|i| {
                    i.state == UploadItemState::Uploading
                        && (i.current_bytes() != i.shown_bytes
                            || i.last_sample.is_some_and(|(t, _)| {
                                now.saturating_duration_since(t) >= Duration::from_millis(250)
                            }))
                });
                (true, any_delta)
            }
        };
        if !still_active {
            if cx.has_global::<Self>() {
                cx.global_mut::<Self>().ticker = None;
            }
            return false;
        }
        if changed {
            cx.update_global::<Self, _>(|store, _| {
                for item in &mut store.items {
                    item.sample_progress(now);
                }
            });
        }
        true
    }

    pub(crate) fn cancel_item(id: u64, cx: &mut App) {
        let mut job_to_cancel: Option<i64> = None;
        cx.update_global::<Self, _>(|store, _| {
            if let Some(item) = store.items.iter_mut().find(|i| i.id == id)
                && item.state.is_active()
            {
                item.cancel.store(true, Ordering::Relaxed);
                job_to_cancel = item.job_id;
                if item.state == UploadItemState::Queued {
                    item.state = UploadItemState::Cancelled;
                }
            }
        });
        if let Some(job_id) = job_to_cancel
            && let Some(drive) = crate::tg_bridge::TgRuntime::drive(cx)
        {
            crate::explorer::spawn_thread("tg-cancel-job", move || {
                let _ = drive.cancel_upload_job(job_id);
            });
        }
    }

    pub(crate) fn cancel_all(cx: &mut App) {
        let mut jobs: Vec<i64> = Vec::new();
        cx.update_global::<Self, _>(|store, _| {
            for item in &mut store.items {
                if item.state.is_active() {
                    item.cancel.store(true, Ordering::Relaxed);
                    if let Some(jid) = item.job_id {
                        jobs.push(jid);
                    }
                    if item.state == UploadItemState::Queued {
                        item.state = UploadItemState::Cancelled;
                    }
                }
            }
        });
        if !jobs.is_empty()
            && let Some(drive) = crate::tg_bridge::TgRuntime::drive(cx)
        {
            crate::explorer::spawn_thread("tg-cancel-all", move || {
                for jid in jobs {
                    let _ = drive.cancel_upload_job(jid);
                }
            });
        }
    }

    /// Retries a single failed or cancelled item directly in-place on a background thread.
    pub(crate) fn retry_item(id: u64, cx: &mut App) {
        let Some(drive) = crate::tg_bridge::TgRuntime::drive(cx) else {
            return;
        };
        let mut retry_info: Option<(PathBuf, PathBuf, String, u64, CollisionPolicy, UploadHandle)> =
            None;
        cx.update_global::<Self, _>(|store, _| {
            if let Some(item) = store.items.iter_mut().find(|i| i.id == id)
                && matches!(
                    item.state,
                    UploadItemState::Failed(_) | UploadItemState::Cancelled
                )
            {
                let total = std::fs::metadata(&item.local_path)
                    .map(|m| m.len())
                    .unwrap_or(item.total_bytes);
                item.total_bytes = total;
                item.uploaded_bytes.store(0, Ordering::Relaxed);
                item.shown_bytes = 0;
                item.cancel.store(false, Ordering::Relaxed);
                item.speed_bps = 0;
                item.last_sample = None;
                item.job_id = None;
                item.state = UploadItemState::Queued;
                let handle = UploadHandle {
                    id: item.id,
                    total_bytes: total,
                    uploaded_bytes: Arc::clone(&item.uploaded_bytes),
                    cancel: Arc::clone(&item.cancel),
                    op_progress: None,
                    op_reported: AtomicU64::new(0),
                };
                retry_info = Some((
                    item.local_path.clone(),
                    item.target_folder.clone(),
                    item.target_drive_path.clone(),
                    total,
                    item.collision_policy,
                    handle,
                ));
            }
        });
        let Some((local_path, target_folder, target_drive_path, total_bytes, policy, handle)) =
            retry_info
        else {
            return;
        };
        Self::ensure_ticker(cx);
        crate::explorer::spawn_thread("tg-retry-upload", move || {
            let fg_guard = drive.begin_foreground_upload();
            if let Err(err) =
                arke_remote::tg_ffi::validate_file_size(total_bytes, drive.is_premium())
            {
                handle.mark_failed(err.to_string());
                return;
            }
            let job = match drive.enqueue_upload(EnqueueUpload {
                local_source_path: local_path,
                target_drive_path,
                collision_policy: policy,
                is_live_edit: false,
            }) {
                Ok(j) => j,
                Err(err) => {
                    handle.mark_failed(err.to_string());
                    return;
                }
            };
            handle.set_job_id(job.id);
            if !drive.is_online() {
                handle.mark_offline_queued();
                return;
            }
            handle.mark_uploading();
            let uploaded = match drive.process_upload_job_with_progress(job.id, Some(&handle)) {
                Ok(QueueStepOutcome::Uploaded { outcome, .. }) => {
                    handle.mark_done(outcome.deduplicated);
                    crate::remote_shell::changed_elsewhere(target_folder);
                    true
                }
                Ok(QueueStepOutcome::Skipped { .. }) => {
                    handle.mark_done(false);
                    false
                }
                Ok(QueueStepOutcome::Offline) => {
                    handle.mark_offline_queued();
                    false
                }
                Ok(QueueStepOutcome::DeferredRetry { error, .. }) => {
                    handle.mark_failed(error);
                    false
                }
                Ok(QueueStepOutcome::RejectedTooLarge {
                    size,
                    limit,
                    is_premium,
                    ..
                }) => {
                    let err = arke_remote::tg_ffi::TdError::FileTooLarge {
                        size,
                        limit,
                        is_premium,
                    };
                    handle.mark_failed(err.to_string());
                    false
                }
                Ok(QueueStepOutcome::Empty) => {
                    handle.mark_cancelled();
                    false
                }
                Err(arke_remote::RemoteError::Cancelled) => {
                    handle.mark_cancelled();
                    false
                }
                Err(err) => {
                    handle.mark_failed(err.to_string());
                    false
                }
            };
            drop(fg_guard);
            if uploaded {
                let _ = drive.maybe_flush_manifest();
            }
        });
    }
}

/// Formats remaining seconds into a crisp, Google Drive-style ETA (`< 1s left`, `14s left`, `2m 10s left`).
fn format_eta(secs: u64) -> String {
    if secs < 1 {
        "< 1s left".to_owned()
    } else if secs < 60 {
        format!("{secs}s left")
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m left")
        } else {
            format!("{m}m {s}s left")
        }
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        format!("{h}h {m}m left")
    }
}

/// Formats transfer speed compactly (`4.8 MB/s`).
fn format_speed(bps: u64) -> String {
    format!("{}/s", format_size(bps))
}

/// Sprite-cached circular progress ring for each actively uploading file row.
fn file_progress_ring(fraction: f32) -> AnyElement {
    let size = theme::scaled_px(20.);
    let sweep = fraction.clamp(0.05, 1.0);
    let layer = |path: SharedString| svg().absolute().top_0().left_0().size(size).path(path);
    div()
        .relative()
        .flex_none()
        .size(size)
        .child(layer(crate::assets::RING_TRACK.into()).text_color(theme::line_strong()))
        .child(layer(crate::assets::ring_arc(sweep).into()).text_color(theme::signal()))
        .into_any_element()
}

/// Filled Google Drive-style green check badge for completed uploads.
fn done_badge() -> AnyElement {
    let size = theme::scaled_px(20.);
    div()
        .flex_none()
        .size(size)
        .rounded(theme::R_FULL)
        .bg(success_green())
        .flex()
        .items_center()
        .justify_center()
        .child(
            svg()
                .path(Icon::Check.path())
                .size(theme::scaled_px(12.))
                .text_color(theme::on_signal()),
        )
        .into_any_element()
}

/// Compact circular hover button for row icon controls.
fn icon_action_btn(
    id: impl Into<gpui::ElementId>,
    icon: Icon,
    tip: &'static str,
    color: gpui::Rgba,
    hover_color: gpui::Rgba,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .a11y_button(tip)
        .flex_none()
        .size(theme::scaled_px(24.))
        .rounded(theme::R_FULL)
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_color(color)
        .hover(move |s| s.bg(theme::wash_strong()).text_color(hover_color))
        .child(svg().path(icon.path()).size(theme::icon_sm()))
        .tooltip_below(tip)
}

/// Renders the unified Google Drive-style per-file ARC Drive upload section inside the top-bar
/// File Operations popover (`explorer/op_view.rs`).
#[expect(
    clippy::too_many_lines,
    reason = "upload summary bar and per-file progress rows read top to bottom"
)]
pub(crate) fn render_upload_section(cx: &mut Context<Explorer>) -> Option<AnyElement> {
    let items = {
        let store = cx.try_global::<UploadTrayStore>()?;
        if store.items.is_empty() {
            return None;
        }
        store.items.clone()
    };

    let active_count = items.iter().filter(|i| i.state.is_active()).count();
    let done_count = items
        .iter()
        .filter(|i| matches!(i.state, UploadItemState::Done { .. }))
        .count();
    let failed_count = items
        .iter()
        .filter(|i| matches!(i.state, UploadItemState::Failed(_)))
        .count();
    let offline_count = items
        .iter()
        .filter(|i| i.state == UploadItemState::OfflineQueued)
        .count();

    let total_bytes: u64 = items
        .iter()
        .filter(|i| !matches!(i.state, UploadItemState::Cancelled))
        .map(|i| i.total_bytes)
        .sum();
    let done_bytes: u64 = items
        .iter()
        .filter(|i| !matches!(i.state, UploadItemState::Cancelled))
        .map(UploadItem::current_bytes)
        .sum();
    let overall_frac: f32 = if active_count == 0 {
        1.0
    } else if total_bytes == 0 {
        0.0
    } else {
        (done_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0) as f32
    };
    let overall_pct: u8 = if active_count == 0 {
        100
    } else if total_bytes == 0 {
        0
    } else {
        ((done_bytes.saturating_mul(100)) / total_bytes).min(99) as u8
    };
    let total_speed: u64 = items
        .iter()
        .filter(|i| i.state == UploadItemState::Uploading)
        .map(|i| i.speed_bps)
        .sum();

    let summary_title = if active_count > 0 {
        if active_count == 1 {
            "Uploading 1 item".to_owned()
        } else {
            format!("Uploading {active_count} items")
        }
    } else if failed_count > 0 && done_count > 0 {
        format!("{done_count} uploaded · {failed_count} failed")
    } else if failed_count > 0 {
        if failed_count == 1 {
            "1 upload failed".to_owned()
        } else {
            format!("{failed_count} uploads failed")
        }
    } else if offline_count > 0 {
        if offline_count == 1 {
            "1 upload queued (offline)".to_owned()
        } else {
            format!("{offline_count} uploads queued (offline)")
        }
    } else if done_count == 1 {
        "1 upload complete".to_owned()
    } else if done_count > 1 {
        format!("{done_count} uploads complete")
    } else {
        "Uploads cancelled".to_owned()
    };

    let status_icon = if active_count > 0 {
        svg()
            .path(Icon::CloudSyncing.path())
            .size(theme::icon_sm())
            .flex_none()
            .text_color(theme::signal())
            .into_any_element()
    } else if failed_count > 0 {
        svg()
            .path(Icon::CloudError.path())
            .size(theme::icon_sm())
            .flex_none()
            .text_color(theme::danger())
            .into_any_element()
    } else if done_count > 0 {
        svg()
            .path(Icon::Check.path())
            .size(theme::icon_sm())
            .flex_none()
            .text_color(success_green())
            .into_any_element()
    } else {
        svg()
            .path(Icon::Cloud.path())
            .size(theme::icon_sm())
            .flex_none()
            .text_color(theme::text_muted())
            .into_any_element()
    };

    let summary_bar = div()
        .flex_none()
        .px(theme::s_8())
        .py(theme::s_6())
        .rounded(theme::r_8())
        .bg(theme::card())
        .flex()
        .flex_col()
        .gap(theme::s_6())
        .child(
            div()
                .flex()
                .items_center()
                .gap(theme::s_6())
                .child(status_icon)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(theme::s_6())
                        .child(
                            div()
                                .truncate()
                                .text_size(theme::fs_12())
                                .font_weight(theme::FW_STRONG)
                                .text_color(theme::text())
                                .child(summary_title),
                        )
                        .when(active_count > 0, |d| {
                            d.child(
                                div()
                                    .flex_none()
                                    .px(theme::s_6())
                                    .py(px(1.))
                                    .rounded(theme::R_FULL)
                                    .bg(theme::signal_wash())
                                    .text_size(theme::fs_11())
                                    .font_weight(theme::FW_STRONG)
                                    .text_color(theme::signal())
                                    .child(format!("{overall_pct}%")),
                            )
                        })
                        .when(active_count > 0 && total_speed >= 1024, |d| {
                            d.child(
                                div()
                                    .flex_none()
                                    .text_size(theme::fs_11())
                                    .text_color(theme::text_subtle())
                                    .child(format_speed(total_speed)),
                            )
                        }),
                )
                .when(active_count > 1, |d| {
                    d.child(
                        div()
                            .id("op-upload-cancel-all")
                            .flex_none()
                            .px(theme::s_6())
                            .py(px(2.))
                            .rounded(theme::r_4())
                            .cursor_pointer()
                            .text_size(theme::fs_12())
                            .text_color(theme::text_muted())
                            .hover(|s| s.bg(theme::wash_strong()).text_color(theme::danger()))
                            .child("Cancel all")
                            .on_click(cx.listener(|_, _: &ClickEvent, _, cx| {
                                UploadTrayStore::cancel_all(cx);
                            })),
                    )
                }),
        )
        .when(active_count > 0, |d| {
            d.child(
                div()
                    .h(px(3.))
                    .w_full()
                    .rounded(theme::R_FULL)
                    .bg(theme::wash_strong())
                    .overflow_hidden()
                    .child(
                        div()
                            .h_full()
                            .rounded(theme::R_FULL)
                            .bg(theme::signal())
                            .w(relative(overall_frac.max(0.02))),
                    ),
            )
        });

    let mut ordered: Vec<&UploadItem> = items.iter().collect();
    ordered.sort_by_key(|item| match item.state {
        UploadItemState::Uploading => (0u8, item.id),
        UploadItemState::Preparing => (1u8, item.id),
        UploadItemState::Queued => (2u8, item.id),
        UploadItemState::OfflineQueued => (3u8, item.id),
        UploadItemState::Failed(_) => (4u8, u64::MAX - item.id),
        UploadItemState::Done { .. } => (5u8, u64::MAX - item.id),
        UploadItemState::Cancelled => (6u8, u64::MAX - item.id),
    });

    let rows: Vec<AnyElement> = ordered
        .into_iter()
        .enumerate()
        .map(|(ix, item)| render_upload_row(ix, item, cx))
        .collect();

    Some(
        div()
            .debug_selector(|| "op-center-uploads".to_owned())
            .flex_none()
            .flex()
            .flex_col()
            .gap(theme::s_4())
            .child(summary_bar)
            .child(div().flex().flex_col().children(rows))
            .into_any_element(),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "single file upload row with icon, percent, linear bar, metadata, and hover-morph ring/action"
)]
fn render_upload_row(ix: usize, item: &UploadItem, cx: &mut Context<Explorer>) -> AnyElement {
    let id = item.id;
    let frac = item.fraction();
    let pct = item.percent();
    let uploaded = item.current_bytes();
    let total = item.total_bytes;

    let (pct_label, pct_color): (String, gpui::Rgba) = match &item.state {
        UploadItemState::Uploading => (format!("{pct}%"), theme::signal()),
        UploadItemState::Preparing => ("0%".to_owned(), theme::text_subtle()),
        UploadItemState::Queued => ("Queued".to_owned(), theme::text_subtle()),
        UploadItemState::Done { .. } => ("100%".to_owned(), success_green()),
        UploadItemState::OfflineQueued => ("Offline".to_owned(), theme::text_subtle()),
        UploadItemState::Failed(_) => ("Failed".to_owned(), theme::danger()),
        UploadItemState::Cancelled => ("Cancelled".to_owned(), theme::text_subtle()),
    };

    let subtitle: (String, gpui::Rgba) = match &item.state {
        UploadItemState::Uploading => {
            let mut parts = vec![format!(
                "{} of {}",
                format_size(uploaded),
                format_size(total)
            )];
            if item.speed_bps >= 1024 {
                parts.push(format_speed(item.speed_bps));
            }
            if let Some(eta) = item.eta_text() {
                parts.push(eta);
            }
            (parts.join(" · "), theme::text_subtle())
        }
        UploadItemState::Preparing => (
            format!("Preparing · {}", format_size(total)),
            theme::text_subtle(),
        ),
        UploadItemState::Queued => (
            format!("Waiting · {}", format_size(total)),
            theme::text_subtle(),
        ),
        UploadItemState::Done { deduplicated: true } => (
            format!("{} · Instant upload", format_size(total)),
            theme::text_subtle(),
        ),
        UploadItemState::Done {
            deduplicated: false,
        } => (
            format!("{} · Uploaded", format_size(total)),
            theme::text_subtle(),
        ),
        UploadItemState::OfflineQueued => (
            format!("{} · Will upload when online", format_size(total)),
            theme::text_subtle(),
        ),
        UploadItemState::Failed(err) => (err.clone(), theme::danger()),
        UploadItemState::Cancelled => ("Upload cancelled".to_owned(), theme::text_subtle()),
    };

    let show_bar = item.state.is_active();
    let row_group: SharedString = format!("op-upload-row-{id}").into();
    let target_folder = item.target_folder.clone();
    let is_done = matches!(item.state, UploadItemState::Done { .. });

    let trailing: AnyElement = match &item.state {
        UploadItemState::Uploading => {
            // Google Drive signature: live circular progress ring that morphs into Cancel on hover.
            div()
                .id(("op-upload-cancel-ring", id as usize))
                .a11y_button("Cancel upload")
                .relative()
                .flex_none()
                .size(theme::scaled_px(24.))
                .rounded(theme::R_FULL)
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover(|s| s.bg(theme::wash_strong()))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .group_hover(row_group.clone(), gpui::Styled::invisible)
                        .child(file_progress_ring(frac)),
                )
                .child(
                    div()
                        .absolute()
                        .inset_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .invisible()
                        .group_hover(row_group.clone(), gpui::Styled::visible)
                        .text_color(theme::danger())
                        .child(svg().path(Icon::Close.path()).size(theme::icon_sm())),
                )
                .tooltip_below("Cancel upload")
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(cx.listener(move |_, _: &ClickEvent, _, cx| {
                    UploadTrayStore::cancel_item(id, cx);
                }))
                .into_any_element()
        }
        UploadItemState::Queued | UploadItemState::Preparing => icon_action_btn(
            ("op-upload-cancel", id as usize),
            Icon::Close,
            "Cancel upload",
            theme::text_muted(),
            theme::danger(),
        )
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(move |_, _: &ClickEvent, _, cx| {
            UploadTrayStore::cancel_item(id, cx);
        }))
        .into_any_element(),
        UploadItemState::Done { .. } => done_badge(),
        UploadItemState::Failed(_) | UploadItemState::Cancelled => icon_action_btn(
            ("op-upload-retry", id as usize),
            Icon::Refresh,
            "Retry upload",
            theme::text_muted(),
            theme::signal(),
        )
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(move |_, _: &ClickEvent, _, cx| {
            UploadTrayStore::retry_item(id, cx);
        }))
        .into_any_element(),
        UploadItemState::OfflineQueued => svg()
            .path(Icon::Cloud.path())
            .size(theme::icon())
            .flex_none()
            .text_color(theme::text_subtle())
            .into_any_element(),
    };

    div()
        .id(("op-upload-row", id as usize))
        .group(row_group)
        .flex_none()
        .px(theme::s_8())
        .py(theme::s_8())
        .rounded(theme::r_8())
        .when(ix > 0, |d| d.border_t_1().border_color(theme::line()))
        .flex()
        .items_center()
        .gap(theme::scaled_px(10.))
        .hover(|s| s.bg(theme::wash()))
        .when(is_done, |d| {
            d.cursor_pointer()
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.navigate(target_folder.clone(), NavKind::New, cx);
                    this.dismiss_ops(cx);
                }))
        })
        .child(path_icon(&item.local_path, theme::icon()))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(theme::s_8())
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(theme::fs_13())
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme::text())
                                .child(item.name.clone()),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_size(theme::fs_12())
                                .font_weight(theme::FW_STRONG)
                                .text_color(pct_color)
                                .child(pct_label),
                        ),
                )
                .when(show_bar, |d| {
                    d.child(
                        div()
                            .h(px(3.))
                            .w_full()
                            .rounded(theme::R_FULL)
                            .bg(theme::wash_strong())
                            .overflow_hidden()
                            .child(div().h_full().rounded(theme::R_FULL).bg(theme::signal()).w(
                                relative(if item.state == UploadItemState::Uploading {
                                    frac.max(0.02)
                                } else {
                                    0.0
                                }),
                            )),
                    )
                })
                .child(
                    div()
                        .truncate()
                        .text_size(theme::fs_11())
                        .text_color(subtitle.1)
                        .child(subtitle.0),
                ),
        )
        .child(trailing)
        .into_any_element()
}

/// Converts a canonical ARC Drive path (`"/Docs/a.txt"`) into its parent `tg://drive` URL path.
pub(crate) fn target_folder_url(drive_path: &str) -> PathBuf {
    crate::tg_bridge::parent_drive_url(drive_path)
}

/// Resolves whether a local path is a file or directory for pre-registration.
pub(crate) fn collect_local_files(
    local: &Path,
    url: &arke_core::remote::RemoteUrl,
    out: &mut Vec<(PathBuf, arke_core::remote::RemoteUrl, u64)>,
) -> std::io::Result<bool> {
    let meta = std::fs::symlink_metadata(local)?;
    if meta.is_dir() {
        let mut skipped_symlink = false;
        for entry in std::fs::read_dir(local)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            skipped_symlink |= collect_local_files(&entry.path(), &url.join(&name), out)?;
        }
        return Ok(skipped_symlink);
    }
    if meta.is_symlink() && std::fs::metadata(local).is_ok_and(|m| m.is_dir()) {
        return Ok(true);
    }
    let len = std::fs::metadata(local)?.len();
    out.push((local.to_path_buf(), url.clone(), len));
    Ok(false)
}
