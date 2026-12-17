//! Unmount and mass-delete protection guard shared by the WinFsp virtual drive and selective
//! local sync folders.
//!
//! Protects user data against accidental mass deletion when:
//! - The WinFsp virtual volume unmounts or disconnects unexpectedly
//! - An external/removable volume hosting a synced local folder disconnects
//! - An abnormal burst of deletions occurs (`> 50%` of tracked items in a root or `> 100` items
//!   within 5 seconds)
//!
//! When triggered, sync pauses immediately for the affected root and records an actionable
//! [`MassDeleteAlert`] so the user can explicitly [`MassDeleteDecision::Approve`] propagation to
//! 30-day virtual `Trash`/local disk or [`MassDeleteDecision::RejectAndRestore`] affected items.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::proto::{
    ErrorCategory, ErrorLogEntry, GuardScope, MassDeleteAlert, PausedRootInfo,
    PendingDeleteDirection, RootPauseReason,
};
use crate::writeback::ErrorLogReporter;

/// Default sliding burst window for mass-delete detection (5 seconds per Ticket 06).
pub const DEFAULT_BURST_WINDOW: Duration = Duration::from_secs(5);

/// Default absolute count threshold within [`DEFAULT_BURST_WINDOW`] (`> 100` items trips guard).
pub const DEFAULT_MAX_BURST_DELETES: usize = 100;

/// Minimum tracked root size before the `> 50%` ratio guard activates (avoids false positives on
/// tiny 1–3 item folders while catching >50% wipes on real roots).
pub const DEFAULT_MIN_ITEMS_FOR_RATIO: usize = 4;

/// Maximum number of representative sample paths included in a [`MassDeleteAlert`].
const MAX_SAMPLE_PATHS: usize = 5;

/// Configurable thresholds governing mass-delete burst detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MassDeletePolicy {
    /// Sliding time window over which deletions are accumulated (default: 5 seconds).
    pub burst_window: Duration,
    /// Strictly more than this many deleted items within `burst_window` trips the guard (default: 100).
    pub max_burst_deletes: usize,
    /// Minimum tracked items in a root before the `> 50%` ratio check activates (default: 4).
    pub min_items_for_ratio: usize,
}

impl Default for MassDeletePolicy {
    fn default() -> Self {
        Self {
            burst_window: DEFAULT_BURST_WINDOW,
            max_burst_deletes: DEFAULT_MAX_BURST_DELETES,
            min_items_for_ratio: DEFAULT_MIN_ITEMS_FOR_RATIO,
        }
    }
}

impl MassDeletePolicy {
    /// Returns `true` when deleting `burst_count` items out of `total_items` within
    /// `self.burst_window` exceeds safety limits (`> max_burst_deletes` OR `> 50%` of root).
    pub const fn exceeds_threshold(&self, burst_count: usize, total_items: usize) -> bool {
        if burst_count > self.max_burst_deletes {
            return true;
        }
        total_items >= self.min_items_for_ratio && burst_count.saturating_mul(2) > total_items
    }
}

/// Probe checking whether the underlying volume/directory hosting a synced local folder is mounted
/// and readable (replaced by a deterministic stub in unit tests).
pub trait VolumePresenceProbe: Send + Sync + 'static {
    /// Returns `true` when the volume and directory at `local_root` are present and readable.
    fn is_root_available(&self, local_root: &Path) -> bool;
}

/// Production [`VolumePresenceProbe`] verifying both volume root availability and directory
/// readability on disk.
pub struct SystemVolumeProbe;

impl VolumePresenceProbe for SystemVolumeProbe {
    fn is_root_available(&self, local_root: &Path) -> bool {
        if let Some(vol_root) = volume_root_of(local_root)
            && !vol_root.exists()
        {
            return false;
        }
        local_root.is_dir() && fs::read_dir(local_root).is_ok()
    }
}

/// Extracts the volume/drive root of `path` (e.g. `E:\` on Windows, `/` on Unix).
pub fn volume_root_of(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    let first = components.next()?;
    let mut root = PathBuf::from(first.as_os_str());
    if let Some(second) = components.next()
        && matches!(second, std::path::Component::RootDir)
    {
        root.push(second.as_os_str());
    }
    Some(root)
}

/// Held batch of deletions associated with a pending [`MassDeleteAlert`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDeleteBatch {
    /// Public alert metadata surfaced over IPC.
    pub alert: MassDeleteAlert,
    /// Items that triggered the guard and have NOT been propagated yet.
    pub held_paths: Vec<String>,
    /// Items that were already propagated earlier inside the same 5-second burst window so
    /// [`crate::proto::MassDeleteDecision::RejectAndRestore`] can restore them too.
    pub burst_propagated_paths: Vec<String>,
}

/// Outcome of checking a candidate deletion batch against [`SafetyGuard`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardCheck {
    /// Deletion is within normal thresholds and may proceed.
    Allow,
    /// Root is already paused (e.g., volume unmounted/disconnected or prior pending alert).
    Paused(RootPauseReason),
    /// Deletion tripped the mass-delete threshold; root is now paused with a confirmation alert.
    Triggered(MassDeleteAlert),
}

#[derive(Clone, Debug)]
struct BurstRecord {
    at: Instant,
    path: String,
    weight: usize,
}

type BurstHistoryMap = BTreeMap<(GuardScope, PendingDeleteDirection), VecDeque<BurstRecord>>;

struct GuardInner {
    next_alert_id: u64,
    paused_roots: BTreeMap<GuardScope, PausedRootInfo>,
    pending_batches: BTreeMap<u64, PendingDeleteBatch>,
    /// Sliding 5-second history of already-propagated deletions per `(scope, direction)`.
    burst_history: BurstHistoryMap,
}

/// Thread-safe unmount and mass-delete protection guard shared across `arke-syncd`.
pub struct SafetyGuard {
    policy: MassDeletePolicy,
    error_reporter: Mutex<Option<ErrorLogReporter>>,
    inner: Mutex<GuardInner>,
}

impl SafetyGuard {
    /// Creates a new [`SafetyGuard`] with `policy` and an optional Error Log reporter.
    pub fn new(policy: MassDeletePolicy, error_reporter: Option<ErrorLogReporter>) -> Arc<Self> {
        Arc::new(Self {
            policy,
            error_reporter: Mutex::new(error_reporter),
            inner: Mutex::new(GuardInner {
                next_alert_id: 1,
                paused_roots: BTreeMap::new(),
                pending_batches: BTreeMap::new(),
                burst_history: BTreeMap::new(),
            }),
        })
    }

    /// Creates a [`SafetyGuard`] with [`MassDeletePolicy::default`].
    pub fn with_defaults(error_reporter: Option<ErrorLogReporter>) -> Arc<Self> {
        Self::new(MassDeletePolicy::default(), error_reporter)
    }

    /// Installs or replaces the structured daemon Error Log reporter.
    pub fn set_error_reporter(&self, reporter: ErrorLogReporter) {
        *self.error_reporter.lock() = Some(reporter);
    }

    /// Returns the active [`MassDeletePolicy`].
    pub const fn policy(&self) -> MassDeletePolicy {
        self.policy
    }

    /// Pauses sync for `scope` due to volume unmount or external drive disconnection.
    ///
    /// Returns `true` if this call transitioned `scope` into the paused state (used to avoid
    /// duplicate log entries on repeated ticks). Never overwrites an active `MassDeletePending`
    /// pause so pending user confirmations are never lost.
    pub fn pause_for_volume(
        &self,
        scope: GuardScope,
        reason: RootPauseReason,
        message: String,
        epoch_ms: i64,
    ) -> bool {
        let mut guard = self.inner.lock();
        if let Some(existing) = guard.paused_roots.get(&scope)
            && (matches!(existing.reason, RootPauseReason::MassDeletePending { .. })
                || existing.reason == reason)
        {
            return false;
        }
        let path_hint = scope_path_hint(&scope);
        guard.paused_roots.insert(
            scope.clone(),
            PausedRootInfo {
                scope,
                reason,
                message: message.clone(),
            },
        );
        drop(guard);
        self.emit_error(Some(path_hint), message, epoch_ms);
        true
    }

    /// Resumes a root that was paused due to `VolumeUnmounted` or `VolumeDisconnected` once its
    /// volume has been reconnected and verified. Does NOT clear a `MassDeletePending` pause.
    pub fn resume_verified_volume(&self, scope: &GuardScope) -> bool {
        let mut guard = self.inner.lock();
        let should_resume = guard.paused_roots.get(scope).is_some_and(|info| {
            matches!(
                info.reason,
                RootPauseReason::VolumeUnmounted | RootPauseReason::VolumeDisconnected
            )
        });
        if should_resume {
            guard.paused_roots.remove(scope);
            guard.burst_history.retain(|(s, _), _| s != scope);
        }
        drop(guard);
        should_resume
    }

    /// Returns the active [`RootPauseReason`] for `scope`, if paused.
    pub fn pause_reason(&self, scope: &GuardScope) -> Option<RootPauseReason> {
        self.inner
            .lock()
            .paused_roots
            .get(scope)
            .map(|info| info.reason.clone())
    }

    /// Returns all currently paused roots.
    pub fn paused_roots(&self) -> Vec<PausedRootInfo> {
        self.inner.lock().paused_roots.values().cloned().collect()
    }

    /// Returns all pending [`MassDeleteAlert`]s awaiting user approval or rejection.
    pub fn pending_alerts(&self) -> Vec<MassDeleteAlert> {
        self.inner
            .lock()
            .pending_batches
            .values()
            .map(|b| b.alert.clone())
            .collect()
    }

    /// Evaluates a candidate deletion batch `(paths, candidate_weight)` against `total_items`
    /// within the sliding burst window.
    ///
    /// - When within thresholds, records the items in the 5-second burst window and returns
    ///   [`GuardCheck::Allow`].
    /// - When thresholds are exceeded (`> max_burst_deletes` or `> 50%` of root), immediately
    ///   pauses `scope`, creates a [`MassDeleteAlert`], logs [`ErrorCategory::SafetyGuard`], and
    ///   returns [`GuardCheck::Triggered`].
    pub fn check_or_record_deletions(
        &self,
        scope: &GuardScope,
        direction: PendingDeleteDirection,
        candidate_paths: Vec<String>,
        candidate_weight: usize,
        total_items: usize,
        now: Instant,
        epoch_ms: i64,
    ) -> GuardCheck {
        if candidate_paths.is_empty() || candidate_weight == 0 {
            return GuardCheck::Allow;
        }

        let mut guard = self.inner.lock();

        if let Some(existing) = guard.paused_roots.get(scope).cloned() {
            append_to_pending_alert(
                &mut guard.pending_batches,
                &existing.reason,
                direction,
                candidate_paths,
                candidate_weight,
            );
            return GuardCheck::Paused(existing.reason);
        }

        let history = guard
            .burst_history
            .entry((scope.clone(), direction))
            .or_default();
        prune_expired(history, now, self.policy.burst_window);

        let prior_weight: usize = history.iter().map(|r| r.weight).sum();
        let combined_weight = prior_weight.saturating_add(candidate_weight);
        // Denominator is the pre-burst root size (current live items + already-deleted items in
        // this burst window) so progressive deletions inside 5s are measured against the original root.
        let baseline_total = total_items
            .saturating_add(prior_weight)
            .max(combined_weight);

        if !self
            .policy
            .exceeds_threshold(combined_weight, baseline_total)
        {
            let per_entry_weight = if candidate_paths.len() == 1 {
                candidate_weight
            } else {
                1
            };
            for path in candidate_paths {
                history.push_back(BurstRecord {
                    at: now,
                    path,
                    weight: per_entry_weight,
                });
            }
            return GuardCheck::Allow;
        }

        let burst_propagated_paths: Vec<String> = history.iter().map(|r| r.path.clone()).collect();
        let alert_id = guard.next_alert_id;
        guard.next_alert_id = guard.next_alert_id.saturating_add(1);

        let mut sample_paths: Vec<String> = candidate_paths
            .iter()
            .take(MAX_SAMPLE_PATHS)
            .cloned()
            .collect();
        if sample_paths.len() < MAX_SAMPLE_PATHS {
            for p in &burst_propagated_paths {
                if sample_paths.len() >= MAX_SAMPLE_PATHS {
                    break;
                }
                sample_paths.push(p.clone());
            }
        }

        let scope_label = scope_display_label(scope);
        let message = format!(
            "Paused sync for {scope_label}: abnormal batch deletion detected ({combined_weight} of {baseline_total} items within {}s). Confirm to proceed or reject to restore.",
            self.policy.burst_window.as_secs()
        );

        let alert = MassDeleteAlert {
            id: alert_id,
            timestamp_ms: epoch_ms,
            scope: scope.clone(),
            direction,
            affected_count: combined_weight,
            total_items: baseline_total,
            sample_paths,
            message: message.clone(),
        };

        guard.paused_roots.insert(
            scope.clone(),
            PausedRootInfo {
                scope: scope.clone(),
                reason: RootPauseReason::MassDeletePending { alert_id },
                message: message.clone(),
            },
        );
        guard.pending_batches.insert(
            alert_id,
            PendingDeleteBatch {
                alert: alert.clone(),
                held_paths: candidate_paths,
                burst_propagated_paths,
            },
        );
        drop(guard);

        self.emit_error(Some(scope_path_hint(scope)), message, epoch_ms);
        GuardCheck::Triggered(alert)
    }

    /// Returns `true` if adding `candidate_weight` deletions out of `total_items` for `(scope, direction)`
    /// would exceed the configured burst threshold without mutating state.
    pub fn would_exceed(
        &self,
        scope: &GuardScope,
        direction: PendingDeleteDirection,
        candidate_weight: usize,
        total_items: usize,
        now: Instant,
    ) -> bool {
        if candidate_weight == 0 {
            return false;
        }
        let guard = self.inner.lock();
        let prior_weight: usize =
            guard
                .burst_history
                .get(&(scope.clone(), direction))
                .map_or(0, |hist| {
                    hist.iter()
                        .filter(|r| now.saturating_duration_since(r.at) <= self.policy.burst_window)
                        .map(|r| r.weight)
                        .sum()
                });
        drop(guard);
        let combined = prior_weight.saturating_add(candidate_weight);
        let baseline_total = total_items.saturating_add(prior_weight).max(combined);
        self.policy.exceeds_threshold(combined, baseline_total)
    }

    /// Looks up a pending [`PendingDeleteBatch`] by `alert_id` without removing it.
    pub fn get_pending_batch(&self, alert_id: u64) -> Option<PendingDeleteBatch> {
        self.inner.lock().pending_batches.get(&alert_id).cloned()
    }

    /// Completes resolution of `alert_id`, removing the alert, clearing its root pause, and
    /// resetting that root's burst window so normal sync resumes cleanly.
    pub fn finish_alert(&self, alert_id: u64) -> Option<PendingDeleteBatch> {
        let mut guard = self.inner.lock();
        let batch = guard.pending_batches.remove(&alert_id)?;
        let scope = &batch.alert.scope;
        if guard.paused_roots.get(scope).is_some_and(|info| {
            matches!(
                info.reason,
                RootPauseReason::MassDeletePending { alert_id: id } if id == alert_id
            )
        }) {
            guard.paused_roots.remove(scope);
        }
        guard.burst_history.retain(|(s, _), _| s != scope);
        drop(guard);
        Some(batch)
    }

    /// Removes any paused/alert state for scopes no longer present in active local folder configs.
    pub fn prune_removed_local_scopes(&self, active_scopes: &[GuardScope]) {
        let mut guard = self.inner.lock();
        guard.paused_roots.retain(|scope, _| {
            matches!(scope, GuardScope::VirtualDrive) || active_scopes.contains(scope)
        });
        guard.pending_batches.retain(|_, batch| {
            matches!(batch.alert.scope, GuardScope::VirtualDrive)
                || active_scopes.contains(&batch.alert.scope)
        });
        guard.burst_history.retain(|(scope, _), _| {
            matches!(scope, GuardScope::VirtualDrive) || active_scopes.contains(scope)
        });
        drop(guard);
    }

    fn emit_error(&self, path: Option<String>, message: String, timestamp_ms: i64) {
        let reporter = self.error_reporter.lock().clone();
        if let Some(cb) = reporter {
            cb(ErrorLogEntry {
                id: 0,
                timestamp_ms,
                category: ErrorCategory::SafetyGuard,
                path,
                message,
            });
        }
    }
}

fn append_to_pending_alert(
    pending_batches: &mut BTreeMap<u64, PendingDeleteBatch>,
    reason: &RootPauseReason,
    direction: PendingDeleteDirection,
    candidate_paths: Vec<String>,
    candidate_weight: usize,
) {
    let RootPauseReason::MassDeletePending { alert_id } = reason else {
        return;
    };
    let Some(batch) = pending_batches.get_mut(alert_id) else {
        return;
    };
    if batch.alert.direction != direction {
        return;
    }
    let mut added_paths = 0usize;
    for path in candidate_paths {
        if !batch.held_paths.contains(&path) {
            if batch.alert.sample_paths.len() < MAX_SAMPLE_PATHS {
                batch.alert.sample_paths.push(path.clone());
            }
            batch.held_paths.push(path);
            added_paths += 1;
        }
    }
    if added_paths > 0 {
        let delta = candidate_weight.max(added_paths);
        batch.alert.affected_count = batch.alert.affected_count.saturating_add(delta);
    }
}

fn prune_expired(history: &mut VecDeque<BurstRecord>, now: Instant, window: Duration) {
    while let Some(rec) = history.front() {
        if now.saturating_duration_since(rec.at) > window {
            let _ = history.pop_front();
        } else {
            break;
        }
    }
}

fn scope_display_label(scope: &GuardScope) -> String {
    match scope {
        GuardScope::VirtualDrive => "ARC Drive virtual volume".to_owned(),
        GuardScope::LocalFolder {
            local_path,
            remote_path,
        } => format!("'{local_path}' ({remote_path})"),
    }
}

fn scope_path_hint(scope: &GuardScope) -> String {
    match scope {
        GuardScope::VirtualDrive => "/".to_owned(),
        GuardScope::LocalFolder { remote_path, .. } => remote_path.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratio_and_absolute_burst_thresholds_trigger_alert_and_pause_root() {
        let errors = Arc::new(Mutex::new(Vec::<ErrorLogEntry>::new()));
        let guard = SafetyGuard::new(
            MassDeletePolicy {
                burst_window: Duration::from_secs(5),
                max_burst_deletes: 100,
                min_items_for_ratio: 4,
            },
            Some(Arc::new({
                let e = Arc::clone(&errors);
                move |entry| e.lock().push(entry)
            })),
        );

        let scope = GuardScope::LocalFolder {
            local_path: r"E:\Projects".to_owned(),
            remote_path: "/Computers/PC/Projects".to_owned(),
        };
        let t0 = Instant::now();

        // Deleting 2 of 10 files (20%) is allowed.
        assert_eq!(
            guard.check_or_record_deletions(
                &scope,
                PendingDeleteDirection::LocalToRemoteTrash,
                vec!["a.txt".to_owned(), "b.txt".to_owned()],
                2,
                10,
                t0,
                1_000,
            ),
            GuardCheck::Allow
        );

        // Deleting 4 more files 2s later -> cumulative 6/10 (60% > 50% within 5s) trips guard!
        let check = guard.check_or_record_deletions(
            &scope,
            PendingDeleteDirection::LocalToRemoteTrash,
            vec![
                "c.txt".to_owned(),
                "d.txt".to_owned(),
                "e.txt".to_owned(),
                "f.txt".to_owned(),
            ],
            4,
            8,
            t0 + Duration::from_secs(2),
            3_000,
        );
        assert!(
            matches!(check, GuardCheck::Triggered(_)),
            "expected mass-delete guard to trigger, got {check:?}"
        );
        let GuardCheck::Triggered(alert) = check else {
            unreachable!();
        };
        assert_eq!(alert.affected_count, 6);
        assert_eq!(alert.total_items, 10);
        assert_eq!(
            guard.pause_reason(&scope),
            Some(RootPauseReason::MassDeletePending { alert_id: alert.id })
        );

        // Held batch remembers BOTH the newly held 4 paths AND the earlier 2 burst paths!
        let batch = guard.get_pending_batch(alert.id).unwrap();
        assert_eq!(batch.held_paths.len(), 4);
        assert_eq!(batch.burst_propagated_paths, vec!["a.txt", "b.txt"]);
        assert_eq!(errors.lock().len(), 1);
        assert_eq!(errors.lock()[0].category, ErrorCategory::SafetyGuard);

        // Finishing the alert clears the pause and resets burst history.
        let finished = guard.finish_alert(alert.id).unwrap();
        assert_eq!(finished.alert.id, alert.id);
        assert_eq!(guard.pause_reason(&scope), None);
        assert!(guard.pending_alerts().is_empty());
    }

    #[test]
    fn absolute_threshold_over_100_trips_even_below_50_percent_and_window_expires() {
        let guard = SafetyGuard::with_defaults(None);
        let scope = GuardScope::VirtualDrive;
        let t0 = Instant::now();

        // 100 deletes out of 500 items (20%) is still <= 100 -> allowed.
        for i in 0..100 {
            assert_eq!(
                guard.check_or_record_deletions(
                    &scope,
                    PendingDeleteDirection::LocalToRemoteTrash,
                    vec![format!("/f{i}.txt")],
                    1,
                    500 - i,
                    t0,
                    1_000,
                ),
                GuardCheck::Allow
            );
        }

        // 101st delete within 5s trips (> 100)!
        let check = guard.check_or_record_deletions(
            &scope,
            PendingDeleteDirection::LocalToRemoteTrash,
            vec!["/f100.txt".to_owned()],
            1,
            400,
            t0 + Duration::from_secs(4),
            5_000,
        );
        assert!(matches!(check, GuardCheck::Triggered(_)));
        let alert_id = guard.pending_alerts()[0].id;
        let _ = guard.finish_alert(alert_id);

        // Deletes spaced > 5s apart do not accumulate into one burst.
        assert_eq!(
            guard.check_or_record_deletions(
                &scope,
                PendingDeleteDirection::LocalToRemoteTrash,
                vec!["/a.txt".to_owned(), "/b.txt".to_owned()],
                2,
                6,
                t0,
                1_000,
            ),
            GuardCheck::Allow
        );
        assert_eq!(
            guard.check_or_record_deletions(
                &scope,
                PendingDeleteDirection::LocalToRemoteTrash,
                vec!["/c.txt".to_owned(), "/d.txt".to_owned()],
                2,
                6,
                t0 + Duration::from_secs(6),
                7_000,
            ),
            GuardCheck::Allow
        );
    }

    #[test]
    fn volume_disconnect_pauses_and_verified_reconnect_resumes_without_clearing_mass_delete() {
        let errors = Arc::new(Mutex::new(Vec::<ErrorLogEntry>::new()));
        let guard = SafetyGuard::with_defaults(Some(Arc::new({
            let e = Arc::clone(&errors);
            move |entry| e.lock().push(entry)
        })));
        let scope = GuardScope::LocalFolder {
            local_path: r"E:\USB".to_owned(),
            remote_path: "/Computers/PC/USB".to_owned(),
        };

        assert!(guard.pause_for_volume(
            scope.clone(),
            RootPauseReason::VolumeDisconnected,
            "Drive E: disconnected".to_owned(),
            1_000,
        ));
        // Duplicate call is idempotent and does not re-emit an error.
        assert!(!guard.pause_for_volume(
            scope.clone(),
            RootPauseReason::VolumeDisconnected,
            "Drive E: disconnected".to_owned(),
            2_000,
        ));
        assert_eq!(
            guard.pause_reason(&scope),
            Some(RootPauseReason::VolumeDisconnected)
        );
        assert_eq!(errors.lock().len(), 1);

        // Verified reconnect clears VolumeDisconnected cleanly.
        assert!(guard.resume_verified_volume(&scope));
        assert_eq!(guard.pause_reason(&scope), None);

        // Trigger a mass-delete pause and verify `resume_verified_volume` NEVER clears it!
        let _ = guard.check_or_record_deletions(
            &scope,
            PendingDeleteDirection::LocalToRemoteTrash,
            vec!["a".into(), "b".into(), "c".into()],
            3,
            4,
            Instant::now(),
            3_000,
        );
        assert!(!guard.resume_verified_volume(&scope));
        assert!(matches!(
            guard.pause_reason(&scope),
            Some(RootPauseReason::MassDeletePending { .. })
        ));
    }
}
