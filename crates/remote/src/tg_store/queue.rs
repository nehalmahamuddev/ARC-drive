//! Durable SQLite-backed Upload Queue surviving disconnects and app restarts (ADR-0002, ADR-0005).

use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::error::{StoreError, StoreResult};
use super::path::normalize_non_root_path;
use super::schema::{with_conn, with_tx};

/// Policy when uploading to a Drive path that already exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollisionPolicy {
    /// Overwrite the existing File Reference (and delete the old Telegram message if unreferenced).
    Replace,
    /// Keep the existing file and upload under a numbered suffix (`"file (2).ext"`).
    KeepBoth,
    /// Skip the upload if an active file already exists at the target Drive path.
    Skip,
}

impl CollisionPolicy {
    /// Stable SQLite wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::KeepBoth => "keep_both",
            Self::Skip => "skip",
        }
    }

    fn parse(raw: &str) -> StoreResult<Self> {
        match raw {
            "replace" => Ok(Self::Replace),
            "keep_both" => Ok(Self::KeepBoth),
            "skip" => Ok(Self::Skip),
            other => Err(StoreError::InvalidOperation(format!(
                "unknown collision policy in database: {other}"
            ))),
        }
    }
}

/// Lifecycle state of a job in the durable Upload Queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadState {
    /// Waiting to be claimed by an upload worker.
    Queued,
    /// Currently transferring to the Drive Channel.
    Uploading,
    /// Failed with a transient error (network / `FLOOD_WAIT`); eligible again at `next_retry_at`.
    FailedRetryable,
    /// Local source file disappeared before upload could start or complete.
    FailedMissingSource,
    /// Completed and recorded in the Metadata Cache.
    Done,
}

impl UploadState {
    /// Stable SQLite wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Uploading => "uploading",
            Self::FailedRetryable => "failed_retryable",
            Self::FailedMissingSource => "failed_missing_source",
            Self::Done => "done",
        }
    }

    fn parse(raw: &str) -> StoreResult<Self> {
        match raw {
            "queued" => Ok(Self::Queued),
            "uploading" => Ok(Self::Uploading),
            "failed_retryable" => Ok(Self::FailedRetryable),
            "failed_missing_source" => Ok(Self::FailedMissingSource),
            "done" => Ok(Self::Done),
            other => Err(StoreError::InvalidOperation(format!(
                "unknown upload state in database: {other}"
            ))),
        }
    }
}

/// Request to enqueue a new local file upload or live-edit save-back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnqueueUpload {
    /// Local file path to read and upload.
    pub local_source_path: PathBuf,
    /// Target canonical Drive path (e.g. `"/Docs/notes.md"`).
    pub target_drive_path: String,
    /// Collision handling if a file already exists at `target_drive_path`.
    pub collision_policy: CollisionPolicy,
    /// True when triggered by editing an opened file from the Content Cache (ADR-0005).
    pub is_live_edit: bool,
}

/// A persisted row in the durable Upload Queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadJob {
    /// Monotonic SQLite job identifier.
    pub id: i64,
    /// Local source file path on disk.
    pub local_source_path: PathBuf,
    /// Target canonical Drive path.
    pub target_drive_path: String,
    /// Collision handling policy.
    pub collision_policy: CollisionPolicy,
    /// True when this upload is a live-edit save-back.
    pub is_live_edit: bool,
    /// Current state-machine state.
    pub state: UploadState,
    /// Number of retryable failures recorded so far.
    pub retry_count: u32,
    /// Earliest Unix epoch ms when a `FailedRetryable` job may be retried.
    pub next_retry_at: i64,
    /// Most recent error message, if any.
    pub last_error: Option<String>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at: i64,
    /// Last state-change timestamp in Unix epoch milliseconds.
    pub updated_at: i64,
}

/// Aggregate `Upload Queue` status for a canonical path or folder prefix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueuePrefixStatus {
    /// `true` when at least one `Queued` or `Uploading` job targets this path or a descendant.
    pub has_pending: bool,
    /// `true` when at least one `FailedRetryable` or `FailedMissingSource` job targets this path
    /// or a descendant.
    pub has_failed: bool,
}

/// Handle to the durable SQLite Upload Queue.
#[derive(Clone)]
pub struct UploadQueue {
    conn: Arc<Mutex<Connection>>,
}

impl UploadQueue {
    pub(crate) fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    /// Persists a new upload job in `Queued` state.
    pub fn enqueue(&self, req: EnqueueUpload, now_ms: i64) -> StoreResult<UploadJob> {
        let target = normalize_non_root_path(&req.target_drive_path)?;
        let source_str = req
            .local_source_path
            .to_str()
            .ok_or_else(|| {
                StoreError::InvalidPath("local source path is not valid UTF-8".to_owned())
            })?
            .to_owned();

        with_conn(&self.conn, |conn| {
            conn.execute(
                "INSERT INTO upload_queue(
                    local_source_path, target_drive_path, collision_policy, is_live_edit,
                    state, retry_count, next_retry_at, last_error, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, NULL, ?6, ?6)",
                params![
                    source_str,
                    target,
                    req.collision_policy.as_str(),
                    i64::from(req.is_live_edit),
                    UploadState::Queued.as_str(),
                    now_ms,
                ],
            )?;
            let id = conn.last_insert_rowid();
            query_job(conn, id)?.ok_or_else(|| StoreError::NotFound(format!("upload job {id}")))
        })
    }

    /// Recovers jobs left in `Uploading` across an app crash or unclean exit, transitioning them
    /// back to `Queued` so they resume automatically on startup.
    pub fn recover_interrupted(&self, now_ms: i64) -> StoreResult<usize> {
        with_conn(&self.conn, |conn| {
            let count = conn.execute(
                "UPDATE upload_queue
                 SET state = ?1, next_retry_at = ?2, updated_at = ?2
                 WHERE state = ?3",
                params![
                    UploadState::Queued.as_str(),
                    now_ms,
                    UploadState::Uploading.as_str(),
                ],
            )?;
            Ok(count)
        })
    }

    /// Claims the next eligible upload job (`Queued`, or `FailedRetryable` whose `next_retry_at`
    /// has elapsed) and transitions it atomically to `Uploading`.
    ///
    /// If a candidate job's local source file is missing on disk, it is gracefully marked
    /// [`UploadState::FailedMissingSource`] and claiming continues with the next ready job.
    pub fn claim_next_ready(&self, now_ms: i64) -> StoreResult<Option<UploadJob>> {
        with_tx(&self.conn, |tx| {
            loop {
                let candidate: Option<UploadJob> = tx
                    .query_row(
                        "SELECT id, local_source_path, target_drive_path, collision_policy, is_live_edit,
                                state, retry_count, next_retry_at, last_error, created_at, updated_at
                         FROM upload_queue
                         WHERE state = ?1 OR (state = ?2 AND next_retry_at <= ?3)
                         ORDER BY id ASC
                         LIMIT 1",
                        params![
                            UploadState::Queued.as_str(),
                            UploadState::FailedRetryable.as_str(),
                            now_ms,
                        ],
                        row_to_job,
                    )
                    .optional()?
                    .transpose()?;

                let Some(mut job) = candidate else {
                    return Ok(None);
                };

                if !job.local_source_path.is_file() {
                    let msg = format!(
                        "local source file missing: {}",
                        job.local_source_path.display()
                    );
                    tx.execute(
                        "UPDATE upload_queue
                         SET state = ?1, last_error = ?2, updated_at = ?3
                         WHERE id = ?4",
                        params![
                            UploadState::FailedMissingSource.as_str(),
                            msg,
                            now_ms,
                            job.id,
                        ],
                    )?;
                    continue;
                }

                tx.execute(
                    "UPDATE upload_queue
                     SET state = ?1, updated_at = ?2
                     WHERE id = ?3",
                    params![UploadState::Uploading.as_str(), now_ms, job.id],
                )?;
                job.state = UploadState::Uploading;
                job.updated_at = now_ms;
                return Ok(Some(job));
            }
        })
    }

    /// Atomically claims a specific upload job by `job_id` if it is currently eligible
    /// (`Queued` or `FailedRetryable`), transitioning it to `Uploading`.
    ///
    /// Returns `Ok(None)` if the job does not exist or is already being processed / finished.
    pub fn claim_job(&self, job_id: i64, now_ms: i64) -> StoreResult<Option<UploadJob>> {
        with_tx(&self.conn, |tx| {
            let candidate: Option<UploadJob> = tx
                .query_row(
                    "SELECT id, local_source_path, target_drive_path, collision_policy, is_live_edit,
                            state, retry_count, next_retry_at, last_error, created_at, updated_at
                     FROM upload_queue
                     WHERE id = ?1 AND (state = ?2 OR state = ?3)",
                    params![
                        job_id,
                        UploadState::Queued.as_str(),
                        UploadState::FailedRetryable.as_str(),
                    ],
                    row_to_job,
                )
                .optional()?
                .transpose()?;
            let Some(mut job) = candidate else {
                return Ok(None);
            };
            if !job.local_source_path.is_file() {
                let msg = format!(
                    "local source file missing: {}",
                    job.local_source_path.display()
                );
                tx.execute(
                    "UPDATE upload_queue
                     SET state = ?1, last_error = ?2, updated_at = ?3
                     WHERE id = ?4",
                    params![
                        UploadState::FailedMissingSource.as_str(),
                        msg,
                        now_ms,
                        job.id,
                    ],
                )?;
                return Ok(None);
            }
            tx.execute(
                "UPDATE upload_queue
                 SET state = ?1, updated_at = ?2
                 WHERE id = ?3",
                params![UploadState::Uploading.as_str(), now_ms, job.id],
            )?;
            job.state = UploadState::Uploading;
            job.updated_at = now_ms;
            Ok(Some(job))
        })
    }

    /// Marks an upload job as completed (`Done`).
    pub fn mark_done(&self, job_id: i64, now_ms: i64) -> StoreResult<()> {
        with_conn(&self.conn, |conn| {
            let updated = conn.execute(
                "UPDATE upload_queue
                 SET state = ?1, last_error = NULL, updated_at = ?2
                 WHERE id = ?3",
                params![UploadState::Done.as_str(), now_ms, job_id],
            )?;
            if updated == 0 {
                return Err(StoreError::NotFound(format!("upload job {job_id}")));
            }
            Ok(())
        })
    }

    /// Records a retryable failure with backoff, incrementing `retry_count` and scheduling
    /// `next_retry_at = now_ms + backoff_ms`.
    pub fn mark_retryable_failure(
        &self,
        job_id: i64,
        error: &str,
        backoff_ms: u64,
        now_ms: i64,
    ) -> StoreResult<UploadJob> {
        let next_retry_at = now_ms.saturating_add(i64::try_from(backoff_ms).unwrap_or(i64::MAX));
        with_conn(&self.conn, |conn| {
            let updated = conn.execute(
                "UPDATE upload_queue
                 SET state = ?1,
                     retry_count = retry_count + 1,
                     next_retry_at = ?2,
                     last_error = ?3,
                     updated_at = ?4
                 WHERE id = ?5",
                params![
                    UploadState::FailedRetryable.as_str(),
                    next_retry_at,
                    error,
                    now_ms,
                    job_id,
                ],
            )?;
            if updated == 0 {
                return Err(StoreError::NotFound(format!("upload job {job_id}")));
            }
            query_job(conn, job_id)?
                .ok_or_else(|| StoreError::NotFound(format!("upload job {job_id}")))
        })
    }

    /// Marks an upload job as permanently failed due to a missing local source file.
    pub fn mark_missing_source(&self, job_id: i64, error: &str, now_ms: i64) -> StoreResult<()> {
        with_conn(&self.conn, |conn| {
            let updated = conn.execute(
                "UPDATE upload_queue
                 SET state = ?1, last_error = ?2, updated_at = ?3
                 WHERE id = ?4",
                params![
                    UploadState::FailedMissingSource.as_str(),
                    error,
                    now_ms,
                    job_id,
                ],
            )?;
            if updated == 0 {
                return Err(StoreError::NotFound(format!("upload job {job_id}")));
            }
            Ok(())
        })
    }

    /// Resets a failed upload job back to `Queued` so it will be retried immediately.
    pub fn retry_now(&self, job_id: i64, now_ms: i64) -> StoreResult<()> {
        with_conn(&self.conn, |conn| {
            let updated = conn.execute(
                "UPDATE upload_queue
                 SET state = ?1, next_retry_at = ?2, updated_at = ?2
                 WHERE id = ?3 AND state IN (?4, ?5)",
                params![
                    UploadState::Queued.as_str(),
                    now_ms,
                    job_id,
                    UploadState::FailedRetryable.as_str(),
                    UploadState::FailedMissingSource.as_str(),
                ],
            )?;
            if updated == 0 {
                return Err(StoreError::NotFound(format!(
                    "retryable upload job {job_id}"
                )));
            }
            Ok(())
        })
    }

    /// Resets failed upload jobs (optionally scoped to `path_filter` when it is a canonical
    /// non-root ARC Drive path) back to `Queued` with immediate `next_retry_at` so the daemon
    /// retries them on the very next tick.
    pub fn retry_failed_now(&self, path_filter: Option<&str>, now_ms: i64) -> StoreResult<usize> {
        let canonical = path_filter
            .map(str::trim)
            .filter(|p| p.starts_with('/') && *p != "/")
            .and_then(|p| normalize_non_root_path(p).ok());
        with_conn(&self.conn, |conn| {
            let updated = if let Some(target) = canonical {
                conn.execute(
                    "UPDATE upload_queue
                     SET state = ?1, next_retry_at = ?2, updated_at = ?2
                     WHERE target_drive_path = ?3 AND state IN (?4, ?5)",
                    params![
                        UploadState::Queued.as_str(),
                        now_ms,
                        target,
                        UploadState::FailedRetryable.as_str(),
                        UploadState::FailedMissingSource.as_str(),
                    ],
                )?
            } else {
                conn.execute(
                    "UPDATE upload_queue
                     SET state = ?1, next_retry_at = ?2, updated_at = ?2
                     WHERE state IN (?3, ?4)",
                    params![
                        UploadState::Queued.as_str(),
                        now_ms,
                        UploadState::FailedRetryable.as_str(),
                        UploadState::FailedMissingSource.as_str(),
                    ],
                )?
            };
            Ok(updated)
        })
    }

    /// Deletes a job from the Upload Queue (e.g. user cancellation).
    pub fn cancel(&self, job_id: i64) -> StoreResult<bool> {
        with_conn(&self.conn, |conn| {
            let removed = conn.execute("DELETE FROM upload_queue WHERE id = ?1", [job_id])?;
            Ok(removed > 0)
        })
    }

    /// Removes all completed (`Done`) jobs from the table.
    pub fn purge_done(&self) -> StoreResult<usize> {
        with_conn(&self.conn, |conn| {
            let removed = conn.execute(
                "DELETE FROM upload_queue WHERE state = ?1",
                [UploadState::Done.as_str()],
            )?;
            Ok(removed)
        })
    }

    /// Returns `true` if any unfinished `Upload Queue` job (queued, uploading, or retryable)
    /// targets `target_drive_path`.
    pub fn has_pending_for_path(&self, target_drive_path: &str) -> StoreResult<bool> {
        let canonical = normalize_non_root_path(target_drive_path)?;
        let count: i64 = with_conn(&self.conn, |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM upload_queue
                 WHERE target_drive_path = ?1 AND state != ?2",
                params![canonical, UploadState::Done.as_str()],
                |row| row.get(0),
            )?)
        })?;
        Ok(count > 0)
    }

    /// Returns `true` if any unfinished `Upload Queue` job targets `prefix_path` itself or any
    /// descendant path beneath `prefix_path` (including `"/"` for the entire drive).
    pub fn has_pending_under_prefix(&self, prefix_path: &str) -> StoreResult<bool> {
        let canonical = super::path::normalize_path(prefix_path)?;
        if canonical == "/" {
            let count: i64 = with_conn(&self.conn, |conn| {
                Ok(conn.query_row(
                    "SELECT COUNT(*) FROM upload_queue WHERE state != ?1",
                    params![UploadState::Done.as_str()],
                    |row| row.get(0),
                )?)
            })?;
            return Ok(count > 0);
        }
        let mut escaped = String::with_capacity(canonical.len());
        for ch in canonical.chars() {
            if matches!(ch, '\\' | '%' | '_') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        let like_pattern = format!("{escaped}/%");
        let count: i64 = with_conn(&self.conn, |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM upload_queue
                 WHERE (target_drive_path = ?1 OR target_drive_path LIKE ?2 ESCAPE '\\')
                   AND state != ?3",
                params![canonical, like_pattern, UploadState::Done.as_str()],
                |row| row.get(0),
            )?)
        })?;
        Ok(count > 0)
    }

    /// Summarizes unfinished `Upload Queue` jobs targeting `prefix_path` itself or any descendant
    /// path beneath it, distinguishing active/queued transfers from failed jobs.
    pub fn prefix_queue_status(&self, prefix_path: &str) -> StoreResult<QueuePrefixStatus> {
        let canonical = super::path::normalize_path(prefix_path)?;
        let (pending, failed): (i64, i64) = if canonical == "/" {
            with_conn(&self.conn, |conn| {
                Ok(conn.query_row(
                    "SELECT
                        COALESCE(SUM(CASE WHEN state IN (?1, ?2) THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN state IN (?3, ?4) THEN 1 ELSE 0 END), 0)
                     FROM upload_queue",
                    params![
                        UploadState::Queued.as_str(),
                        UploadState::Uploading.as_str(),
                        UploadState::FailedRetryable.as_str(),
                        UploadState::FailedMissingSource.as_str(),
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })?
        } else {
            let mut escaped = String::with_capacity(canonical.len());
            for ch in canonical.chars() {
                if matches!(ch, '\\' | '%' | '_') {
                    escaped.push('\\');
                }
                escaped.push(ch);
            }
            let like_pattern = format!("{escaped}/%");
            with_conn(&self.conn, |conn| {
                Ok(conn.query_row(
                    "SELECT
                        COALESCE(SUM(CASE WHEN state IN (?3, ?4) THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN state IN (?5, ?6) THEN 1 ELSE 0 END), 0)
                     FROM upload_queue
                     WHERE target_drive_path = ?1 OR target_drive_path LIKE ?2 ESCAPE '\\'",
                    params![
                        canonical,
                        like_pattern,
                        UploadState::Queued.as_str(),
                        UploadState::Uploading.as_str(),
                        UploadState::FailedRetryable.as_str(),
                        UploadState::FailedMissingSource.as_str(),
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })?
        };
        Ok(QueuePrefixStatus {
            has_pending: pending > 0,
            has_failed: failed > 0,
        })
    }

    /// Retrieves a single job by ID.
    pub fn get(&self, job_id: i64) -> StoreResult<Option<UploadJob>> {
        with_conn(&self.conn, |conn| query_job(conn, job_id))
    }

    /// Lists upload jobs in FIFO creation order.
    pub fn list(&self, include_done: bool) -> StoreResult<Vec<UploadJob>> {
        let sql = if include_done {
            "SELECT id, local_source_path, target_drive_path, collision_policy, is_live_edit,
                    state, retry_count, next_retry_at, last_error, created_at, updated_at
             FROM upload_queue
             ORDER BY id ASC"
        } else {
            "SELECT id, local_source_path, target_drive_path, collision_policy, is_live_edit,
                    state, retry_count, next_retry_at, last_error, created_at, updated_at
             FROM upload_queue
             WHERE state != 'done'
             ORDER BY id ASC"
        };
        with_conn(&self.conn, |conn| {
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], row_to_job)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row??);
            }
            Ok(out)
        })
    }

    /// Counts jobs that still have pending upload work (`Queued`, `Uploading`, `FailedRetryable`).
    ///
    /// Used before Logout to warn the user about unsynced uploads.
    pub fn pending_count(&self) -> StoreResult<u64> {
        with_conn(&self.conn, |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM upload_queue WHERE state IN (?1, ?2, ?3)",
                params![
                    UploadState::Queued.as_str(),
                    UploadState::Uploading.as_str(),
                    UploadState::FailedRetryable.as_str(),
                ],
                |r| r.get(0),
            )?;
            Ok(count.cast_unsigned())
        })
    }
}

fn query_job(conn: &Connection, job_id: i64) -> StoreResult<Option<UploadJob>> {
    conn.query_row(
        "SELECT id, local_source_path, target_drive_path, collision_policy, is_live_edit,
                state, retry_count, next_retry_at, last_error, created_at, updated_at
         FROM upload_queue
         WHERE id = ?1",
        [job_id],
        row_to_job,
    )
    .optional()?
    .transpose()
}

fn row_to_job(row: &Row<'_>) -> rusqlite::Result<StoreResult<UploadJob>> {
    let id: i64 = row.get(0)?;
    let local_source_path: String = row.get(1)?;
    let target_drive_path: String = row.get(2)?;
    let collision_raw: String = row.get(3)?;
    let is_live_edit = row.get::<_, i64>(4)? != 0;
    let state_raw: String = row.get(5)?;
    let retry_count = u32::try_from(row.get::<_, i64>(6)?).unwrap_or(0);
    let next_retry_at: i64 = row.get(7)?;
    let last_error: Option<String> = row.get(8)?;
    let created_at: i64 = row.get(9)?;
    let updated_at: i64 = row.get(10)?;

    let parsed = (|| -> StoreResult<UploadJob> {
        Ok(UploadJob {
            id,
            local_source_path: PathBuf::from(local_source_path),
            target_drive_path,
            collision_policy: CollisionPolicy::parse(&collision_raw)?,
            is_live_edit,
            state: UploadState::parse(&state_raw)?,
            retry_count,
            next_retry_at,
            last_error,
            created_at,
            updated_at,
        })
    })();
    Ok(parsed)
}
