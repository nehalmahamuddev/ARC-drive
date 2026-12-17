//! ARC Drive local storage engine:
//! - Versioned JSON [`Manifest`] schema, 3-way/timestamp compare-and-merge, and throttled commit
//!   dirty tracking ([`manifest`])
//! - Structured [`CaptionMetadata`] codec (`[arc-drive:v1]...`) and full Drive Channel recovery
//!   rebuilder with virtual `/Inbox` mapping ([`caption`])
//! - Per-account SQLite [`MetadataStore`] (Metadata Cache), FTS5 search index, and virtual Trash
//!   ([`metadata`])
//! - Streaming SHA-256 content-hash deduplication and active+Trash reference counting ([`dedup`])
//! - Durable SQLite [`UploadQueue`] surviving disconnects and app restarts ([`queue`])
//! - Bounded LRU [`ContentCache`] (default 10 GiB) with pinning and Logout account wipe ([`cache`])

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::Connection;

pub mod cache;
pub mod caption;
pub mod dedup;
pub mod error;
pub mod manifest;
pub mod metadata;
pub mod path;
pub mod queue;
mod schema;

pub use cache::{
    CacheEntryKind, CachePutResult, ContentCache, ContentCacheStats,
    DEFAULT_CONTENT_CACHE_MAX_BYTES,
};
pub use caption::{
    CAPTION_PREFIX_V1, CaptionMetadata, ChannelMessage, MAX_TELEGRAM_CAPTION_CHARS, RecoveryReport,
    encode_caption, parse_caption, parse_caption_strict, rebuild_manifest_from_history,
};
pub use dedup::{DedupMatch, hash_bytes, hash_file, hash_reader};
pub use error::{StoreError, StoreResult};
pub use manifest::{
    CommitThrottleConfig, DirtyState, ENTRY_FORMAT_VERSION_V1, FileReference, FolderEntry,
    MANIFEST_SCHEMA_VERSION, Manifest, MergeConflict, MergeResult, Tombstone, TrashEntry,
};
pub use metadata::{
    ArcDriveStorageStats, DEFAULT_SEARCH_LIMIT, DriveNode, MetadataStore, SearchQuery,
    TrashPurgeSummary,
};
pub use path::{INBOX_PATH, ROOT_PATH, normalize_non_root_path, normalize_path};
pub use queue::{
    CollisionPolicy, EnqueueUpload, QueuePrefixStatus, UploadJob, UploadQueue, UploadState,
};

/// SQLite database filename inside each per-account directory.
pub const DRIVE_DB_FILENAME: &str = "metadata.db";

/// Subdirectory name inside each per-account directory for the bounded LRU Content Cache.
pub const CONTENT_CACHE_DIRNAME: &str = "content_cache";

/// Configuration for opening a per-account [`DriveStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriveStoreConfig {
    /// Maximum disk budget for the Content Cache in bytes (default: 2 GiB).
    pub content_cache_max_bytes: u64,
    /// Batching/throttling thresholds for pinned Manifest commits to Telegram.
    pub commit_throttle: CommitThrottleConfig,
}

impl Default for DriveStoreConfig {
    fn default() -> Self {
        Self {
            content_cache_max_bytes: DEFAULT_CONTENT_CACHE_MAX_BYTES,
            commit_throttle: CommitThrottleConfig::default(),
        }
    }
}

/// Unified per-account local storage facade for ARC Drive.
///
/// Shares a single SQLite database (`metadata.db`) across the [`MetadataStore`], [`UploadQueue`],
/// and [`ContentCache`] index, while keeping cached file contents and thumbnails on disk under
/// `content_cache/`.
pub struct DriveStore {
    account_dir: PathBuf,
    conn: Arc<Mutex<Connection>>,
    metadata: MetadataStore,
    upload_queue: UploadQueue,
    content_cache: ContentCache,
}

impl DriveStore {
    /// Opens or creates the per-account SQLite database and Content Cache inside `account_dir`.
    pub fn open(account_dir: impl Into<PathBuf>, config: DriveStoreConfig) -> StoreResult<Self> {
        let account_dir = account_dir.into();
        fs::create_dir_all(&account_dir)?;
        let db_path = account_dir.join(DRIVE_DB_FILENAME);
        let cache_dir = account_dir.join(CONTENT_CACHE_DIRNAME);

        let conn = Arc::new(Mutex::new(schema::open_file(&db_path)?));
        let metadata = MetadataStore::new(Arc::clone(&conn), config.commit_throttle);
        let upload_queue = UploadQueue::new(Arc::clone(&conn));
        let content_cache =
            ContentCache::new(Arc::clone(&conn), cache_dir, config.content_cache_max_bytes)?;

        Ok(Self {
            account_dir,
            conn,
            metadata,
            upload_queue,
            content_cache,
        })
    }

    /// Opens an in-memory SQLite store paired with a disk directory for the Content Cache.
    pub fn open_in_memory(
        cache_dir: impl Into<PathBuf>,
        config: DriveStoreConfig,
    ) -> StoreResult<Self> {
        let cache_dir = cache_dir.into();
        let conn = Arc::new(Mutex::new(schema::open_in_memory()?));
        let metadata = MetadataStore::new(Arc::clone(&conn), config.commit_throttle);
        let upload_queue = UploadQueue::new(Arc::clone(&conn));
        let content_cache = ContentCache::new(
            Arc::clone(&conn),
            cache_dir.clone(),
            config.content_cache_max_bytes,
        )?;

        Ok(Self {
            account_dir: cache_dir,
            conn,
            metadata,
            upload_queue,
            content_cache,
        })
    }

    /// Returns the root per-account directory on disk.
    pub fn account_dir(&self) -> &Path {
        &self.account_dir
    }

    /// Returns the offline SQLite Metadata Cache, FTS5 search, Trash, and ref-count store.
    pub const fn metadata(&self) -> &MetadataStore {
        &self.metadata
    }

    /// Returns the durable Upload Queue.
    pub const fn upload_queue(&self) -> &UploadQueue {
        &self.upload_queue
    }

    /// Returns the bounded LRU Content Cache manager.
    pub const fn content_cache(&self) -> &ContentCache {
        &self.content_cache
    }

    /// Closes the SQLite database connection and permanently wipes all local data for this
    /// account (Metadata Cache, FTS5 index, Upload Queue, and Content Cache) on Logout.
    pub fn wipe_account(self) -> StoreResult<()> {
        let Self {
            account_dir,
            conn,
            metadata,
            upload_queue,
            content_cache,
        } = self;
        drop(metadata);
        drop(upload_queue);
        drop(content_cache);
        match Arc::try_unwrap(conn) {
            Ok(mutex) => {
                let connection = mutex.into_inner();
                drop(connection);
            }
            Err(_) => {
                return Err(StoreError::InvalidOperation(
                    "cannot wipe account while cloned store handles are still active".to_owned(),
                ));
            }
        }
        Self::wipe_account_dir(&account_dir)
    }

    /// Removes an account's local directory (SQLite DB + WAL/SHM + Content Cache) from disk.
    ///
    /// Callers must ensure no open [`DriveStore`] holds handles to files inside `account_dir`
    /// before invoking this on Windows.
    pub fn wipe_account_dir(account_dir: &Path) -> StoreResult<()> {
        match fs::remove_dir_all(account_dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(StoreError::Io(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_ref(
        path: &str,
        size: u64,
        modified_at: i64,
        sha256: Option<&str>,
        msg_id: i64,
    ) -> FileReference {
        FileReference::new(
            path,
            size,
            modified_at,
            sha256.map(str::to_owned),
            msg_id,
            format!("tg_file_{msg_id}"),
            Some("application/octet-stream".to_owned()),
        )
        .unwrap()
    }

    fn sample_hydrated_store(dir: &Path) -> (DriveStore, i64) {
        let store = DriveStore::open(dir, DriveStoreConfig::default()).unwrap();
        let ts_2026_12_15 = 1_797_334_200_000i64; // 2026-12-15T...Z
        let ts_2025_01_10 = 1_736_467_200_000i64; // 2025-01-10T00:00:00Z

        let mut manifest = Manifest::empty(ts_2026_12_15);
        manifest.revision = 7;
        manifest
            .folders
            .push(FolderEntry::new("/EmptyArchive", ts_2025_01_10, ts_2025_01_10).unwrap());
        manifest.files.push(file_ref(
            "/Work/Reports/Q4_Financials.pdf",
            204_800,
            ts_2026_12_15,
            Some(&"a".repeat(64)),
            101,
        ));
        manifest.files.push(file_ref(
            "/Photos/vacation.jpg",
            4_194_304,
            ts_2025_01_10,
            Some(&"b".repeat(64)),
            102,
        ));
        manifest.files.push(file_ref(
            "/Inbox/unmanaged_clip.mp4",
            10_000,
            ts_2026_12_15,
            None,
            103,
        ));

        store
            .metadata()
            .hydrate_from_manifest(&manifest, Some(999))
            .unwrap();
        (store, ts_2026_12_15)
    }

    #[test]
    fn metadata_hydration_and_offline_browsing() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, ts_2026_12_15) = sample_hydrated_store(&tmp.path().join("acct1"));

        let root_items = store.metadata().list_dir("/").unwrap();
        let root_names: Vec<&str> = root_items.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(root_names, vec!["EmptyArchive", "Inbox", "Photos", "Work"]);
        assert!(root_items.iter().all(|n| n.is_folder));

        assert!(
            store
                .metadata()
                .list_dir("/EmptyArchive")
                .unwrap()
                .is_empty()
        );
        let stat_pdf = store
            .metadata()
            .stat("/Work/Reports/Q4_Financials.pdf")
            .unwrap()
            .unwrap();
        assert_eq!(stat_pdf.size, 204_800);
        assert_eq!(stat_pdf.extension, "pdf");
        assert_eq!(stat_pdf.telegram_message_id, Some(101));

        let state = store.metadata().dirty_state().unwrap();
        assert_eq!(state.dirty_ops, 0);
        assert_eq!(state.last_committed_revision, 7);
        assert_eq!(state.manifest_message_id, Some(999));
        assert!(
            !store
                .metadata()
                .should_flush_manifest(ts_2026_12_15 + 10_000)
                .unwrap()
        );
    }

    #[test]
    fn fts5_metadata_search_and_filters() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _) = sample_hydrated_store(&tmp.path().join("acct_search"));

        // FTS5 search by filename prefix.
        let hits = store
            .metadata()
            .search(&SearchQuery::text("Q4_Fin"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/Work/Reports/Q4_Financials.pdf");

        // FTS5 search by path segment + extension.
        let hits = store
            .metadata()
            .search(&SearchQuery::text("Reports pdf"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/Work/Reports/Q4_Financials.pdf");

        // FTS5 search by formatted modified date.
        let hits = store
            .metadata()
            .search(&SearchQuery::text("2025-01-10"))
            .unwrap();
        assert!(hits.iter().any(|n| n.path == "/Photos/vacation.jpg"));

        // FTS5 search by exact size token + structured size/extension filters.
        let hits = store
            .metadata()
            .search(&SearchQuery::text("204800"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/Work/Reports/Q4_Financials.pdf");

        let large_only = store
            .metadata()
            .search(&SearchQuery {
                min_size: Some(1_000_000),
                include_folders: false,
                ..SearchQuery::default()
            })
            .unwrap();
        assert_eq!(large_only.len(), 1);
        assert_eq!(large_only[0].path, "/Photos/vacation.jpg");

        // Special characters in search text never trigger FTS5 syntax errors.
        let safe = store
            .metadata()
            .search(&SearchQuery::text("C++ \"unclosed (expr)"))
            .unwrap();
        assert!(safe.is_empty());
    }

    #[test]
    fn throttled_dirty_tracking_and_manifest_commit_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = DriveStoreConfig {
            commit_throttle: CommitThrottleConfig {
                max_delay_ms: 5_000,
                max_ops: 3,
            },
            ..DriveStoreConfig::default()
        };
        let store = DriveStore::open(tmp.path().join("acct_dirty"), cfg).unwrap();

        store.metadata().create_folder("/A", 1_000).unwrap();
        assert!(!store.metadata().should_flush_manifest(2_000).unwrap());
        // After max_delay_ms elapses, flush becomes due even with 1 op.
        assert!(store.metadata().should_flush_manifest(6_000).unwrap());

        store.metadata().create_folder("/B", 1_500).unwrap();
        assert!(!store.metadata().should_flush_manifest(2_000).unwrap());
        // Hitting max_ops=3 makes flush due immediately.
        store.metadata().create_folder("/C", 1_600).unwrap();
        assert!(store.metadata().should_flush_manifest(1_600).unwrap());

        let next = store.metadata().prepare_manifest_commit(2_000).unwrap();
        assert_eq!(next.revision, 1);
        assert_eq!(next.folders.len(), 3);

        store
            .metadata()
            .mark_manifest_committed(next.revision, 555, 2_100)
            .unwrap();
        let clean = store.metadata().dirty_state().unwrap();
        assert_eq!(clean.dirty_ops, 0);
        assert_eq!(clean.last_committed_revision, 1);
        assert_eq!(clean.manifest_message_id, Some(555));
        assert!(!store.metadata().should_flush_manifest(99_000).unwrap());
    }

    #[test]
    fn dedup_reference_counting_across_active_trash_and_live_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            DriveStore::open(tmp.path().join("acct_dedup"), DriveStoreConfig::default()).unwrap();

        // Hash a real temp file via streaming helper.
        let src = tmp.path().join("contract.pdf");
        std::fs::write(&src, b"ARC Drive lossless document bytes").unwrap();
        let digest = hash_file(&src).unwrap();

        // First upload stores message 500.
        let f1 = file_ref("/Legal/contract.pdf", 33, 1_000, Some(&digest), 500);
        assert_eq!(store.metadata().upsert_file(f1, 1_000).unwrap(), None);

        // Dedup lookup finds message 500 before second upload.
        let hit = store
            .metadata()
            .find_dedup_target(&digest)
            .unwrap()
            .unwrap();
        assert_eq!(hit.telegram_message_id, 500);
        assert_eq!(hit.telegram_file_id, "tg_file_500");

        // Second file reuses message 500 -> ref_count becomes 2.
        let f2 = file_ref("/Backup/contract_copy.pdf", 33, 1_100, Some(&digest), 500);
        assert_eq!(store.metadata().upsert_file(f2, 1_100).unwrap(), None);
        assert_eq!(store.metadata().message_ref_count(500).unwrap(), 2);

        // Moving /Legal/contract.pdf to Trash keeps ref_count == 2!
        let trashed = store
            .metadata()
            .move_to_trash("/Legal/contract.pdf", 1_200)
            .unwrap();
        assert_eq!(trashed.len(), 1);
        assert_eq!(store.metadata().message_ref_count(500).unwrap(), 2);

        // Live-edit /Backup/contract_copy.pdf -> uploads new message 501.
        // Because message 500 is STILL referenced in Trash, it MUST NOT be deleted yet!
        let new_digest = hash_bytes(b"ARC Drive edited bytes");
        let edited = file_ref(
            "/Backup/contract_copy.pdf",
            22,
            1_300,
            Some(&new_digest),
            501,
        );
        let orphaned_on_edit = store
            .metadata()
            .replace_file_live_edit("/Backup/contract_copy.pdf", edited, 1_300)
            .unwrap();
        assert_eq!(orphaned_on_edit, None);
        assert_eq!(store.metadata().message_ref_count(500).unwrap(), 1);
        assert_eq!(store.metadata().message_ref_count(501).unwrap(), 1);

        // Now Empty Trash -> message 500 finally drops from 1 to 0 and is returned for Telegram deletion!
        let to_delete = store.metadata().empty_trash(1_400).unwrap();
        assert_eq!(to_delete, vec![500]);
        assert_eq!(store.metadata().message_ref_count(500).unwrap(), 0);

        // Live-edit /Backup/contract_copy.pdf again (only 1 ref on 501) -> 501 reaches 0 immediately!
        let digest3 = hash_bytes(b"third version");
        let edited2 = file_ref("/Backup/contract_copy.pdf", 13, 1_500, Some(&digest3), 502);
        let orphaned_501 = store
            .metadata()
            .replace_file_live_edit("/Backup/contract_copy.pdf", edited2, 1_500)
            .unwrap();
        assert_eq!(orphaned_501, Some(501));
        assert_eq!(store.metadata().message_ref_count(501).unwrap(), 0);
        assert_eq!(store.metadata().message_ref_count(502).unwrap(), 1);

        // Permanent delete of active file returns 502.
        let deleted_active = store
            .metadata()
            .permanently_delete_active("/Backup/contract_copy.pdf", 1_600)
            .unwrap();
        assert_eq!(deleted_active, vec![502]);
        assert_eq!(store.metadata().message_ref_count(502).unwrap(), 0);
    }

    #[test]
    fn folder_rename_trash_restore_and_collision_resolution() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            DriveStore::open(tmp.path().join("acct_ops"), DriveStoreConfig::default()).unwrap();

        store
            .metadata()
            .upsert_file(
                file_ref(
                    "/Projects/App/readme.md",
                    120,
                    1_000,
                    Some(&"c".repeat(64)),
                    700,
                ),
                1_000,
            )
            .unwrap();

        // Rename folder updates descendants and FTS5 index.
        store
            .metadata()
            .rename_or_move("/Projects", "/Work", 1_100)
            .unwrap();
        assert!(
            store
                .metadata()
                .stat("/Projects/App/readme.md")
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .metadata()
                .stat("/Work/App/readme.md")
                .unwrap()
                .is_some()
        );
        let search_hits = store
            .metadata()
            .search(&SearchQuery::text("Work readme"))
            .unwrap();
        assert_eq!(search_hits.len(), 1);
        assert_eq!(search_hits[0].path, "/Work/App/readme.md");

        // Collision policy resolution.
        assert_eq!(
            store
                .metadata()
                .resolve_collision_path("/Work/App/readme.md", CollisionPolicy::Skip)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .metadata()
                .resolve_collision_path("/Work/App/readme.md", CollisionPolicy::Replace)
                .unwrap()
                .as_deref(),
            Some("/Work/App/readme.md")
        );
        assert_eq!(
            store
                .metadata()
                .resolve_collision_path("/Work/App/readme.md", CollisionPolicy::KeepBoth)
                .unwrap()
                .as_deref(),
            Some("/Work/App/readme (2).md")
        );

        // Soft-delete file to Trash, then restore it cleanly.
        let trashed = store
            .metadata()
            .move_to_trash("/Work/App/readme.md", 1_200)
            .unwrap();
        assert_eq!(trashed.len(), 1);
        assert!(
            store
                .metadata()
                .stat("/Work/App/readme.md")
                .unwrap()
                .is_none()
        );

        let restored = store
            .metadata()
            .restore_from_trash(&trashed[0].id, None, 1_300)
            .unwrap();
        assert_eq!(restored.path, "/Work/App/readme.md");
        assert!(store.metadata().list_trash().unwrap().is_empty());
    }

    #[test]
    fn durable_upload_queue_survives_restart_handles_backoff_and_missing_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_queue");
        let existing_file = tmp.path().join("slides.pptx");
        let vanishing_file = tmp.path().join("temp_edit.txt");
        std::fs::write(&existing_file, b"deck").unwrap();
        std::fs::write(&vanishing_file, b"draft").unwrap();

        let (job1_id, job2_id) = {
            let store = DriveStore::open(&acct_dir, DriveStoreConfig::default()).unwrap();
            let j1 = store
                .upload_queue()
                .enqueue(
                    EnqueueUpload {
                        local_source_path: existing_file,
                        target_drive_path: "/Talks/slides.pptx".to_owned(),
                        collision_policy: CollisionPolicy::KeepBoth,
                        is_live_edit: false,
                    },
                    1_000,
                )
                .unwrap();
            let j2 = store
                .upload_queue()
                .enqueue(
                    EnqueueUpload {
                        local_source_path: vanishing_file.clone(),
                        target_drive_path: "/Notes/temp_edit.txt".to_owned(),
                        collision_policy: CollisionPolicy::Replace,
                        is_live_edit: true,
                    },
                    1_001,
                )
                .unwrap();

            // Simulate job 1 starting upload before an unexpected crash.
            let claimed = store
                .upload_queue()
                .claim_next_ready(1_100)
                .unwrap()
                .unwrap();
            assert_eq!(claimed.id, j1.id);
            assert_eq!(claimed.state, UploadState::Uploading);
            assert_eq!(store.upload_queue().pending_count().unwrap(), 2);
            (j1.id, j2.id)
        };

        // Delete vanishing_file while app is closed.
        std::fs::remove_file(&vanishing_file).unwrap();

        // Re-open store after restart: job 1 recovers from Uploading -> Queued!
        let store = DriveStore::open(&acct_dir, DriveStoreConfig::default()).unwrap();
        assert_eq!(store.upload_queue().recover_interrupted(2_000).unwrap(), 1);
        assert_eq!(
            store.upload_queue().get(job1_id).unwrap().unwrap().state,
            UploadState::Queued
        );

        // Claim job 1, fail transiently with 5s backoff.
        let claimed = store
            .upload_queue()
            .claim_next_ready(2_100)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, job1_id);
        let failed = store
            .upload_queue()
            .mark_retryable_failure(job1_id, "FLOOD_WAIT_5", 5_000, 2_200)
            .unwrap();
        assert_eq!(failed.state, UploadState::FailedRetryable);
        assert_eq!(failed.retry_count, 1);
        assert_eq!(failed.next_retry_at, 7_200);

        // Claiming at t=3_000 skips job 1 (still in backoff), discovers job 2's source is missing,
        // marks job 2 FailedMissingSource, and returns None without blocking.
        assert_eq!(store.upload_queue().claim_next_ready(3_000).unwrap(), None);
        let j2_after = store.upload_queue().get(job2_id).unwrap().unwrap();
        assert_eq!(j2_after.state, UploadState::FailedMissingSource);
        assert!(j2_after.is_live_edit);

        // At t=7_200, backoff has elapsed so job 1 is claimed and completes cleanly.
        let retry_claimed = store
            .upload_queue()
            .claim_next_ready(7_200)
            .unwrap()
            .unwrap();
        assert_eq!(retry_claimed.id, job1_id);
        store.upload_queue().mark_done(job1_id, 7_500).unwrap();
        assert_eq!(store.upload_queue().pending_count().unwrap(), 0);
    }

    #[test]
    fn bounded_lru_content_cache_evicts_oldest_and_wipes_on_logout() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_cache");
        let cfg = DriveStoreConfig {
            content_cache_max_bytes: 100,
            ..DriveStoreConfig::default()
        };
        let store = DriveStore::open(&acct_dir, cfg).unwrap();

        let p1 = store
            .content_cache()
            .put_bytes(
                "sha_a",
                CacheEntryKind::File,
                Some("pdf"),
                &[1u8; 40],
                1_000,
            )
            .unwrap();
        assert_eq!(p1.path.extension().and_then(|e| e.to_str()), Some("pdf"));
        assert!(p1.evicted.is_empty());

        let p2 = store
            .content_cache()
            .put_bytes(
                "sha_b",
                CacheEntryKind::Thumbnail,
                Some("jpg"),
                &[2u8; 40],
                1_100,
            )
            .unwrap();
        assert!(p2.evicted.is_empty());

        // Touch sha_a so sha_b becomes the least-recently-used entry.
        let hit_a = store
            .content_cache()
            .get("sha_a", CacheEntryKind::File, 1_200)
            .unwrap();
        assert_eq!(hit_a.as_deref(), Some(p1.path.as_path()));

        // Inserting 40 bytes pushes total to 120 > 100 -> must evict sha_b (not sha_a!).
        let p3 = store
            .content_cache()
            .put_bytes(
                "sha_c",
                CacheEntryKind::File,
                Some("txt"),
                &[3u8; 40],
                1_300,
            )
            .unwrap();
        assert_eq!(p3.evicted, vec![p2.path.clone()]);
        assert!(!p2.path.exists());
        assert!(p1.path.exists());
        assert!(p3.path.exists());

        let stats = store.content_cache().stats().unwrap();
        assert_eq!(stats.total_bytes, 80);
        assert_eq!(stats.entry_count, 2);
        assert_eq!(stats.max_bytes, 100);

        // Shrinking max_bytes immediately evicts oldest (sha_a).
        let shrunk_evicted = store.content_cache().set_max_bytes(50).unwrap();
        assert_eq!(shrunk_evicted, vec![p1.path]);
        assert_eq!(store.content_cache().stats().unwrap().total_bytes, 40);

        // Full account wipe on Logout closes SQLite handles and removes entire account dir cleanly.
        assert!(acct_dir.exists());
        store.wipe_account().unwrap();
        assert!(!acct_dir.exists());
    }

    #[test]
    fn dedup_reuses_trashed_message_and_protects_it_during_empty_trash() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DriveStore::open(
            tmp.path().join("acct_trash_dedup"),
            DriveStoreConfig::default(),
        )
        .unwrap();

        let digest = hash_bytes(b"shared payload");
        store
            .metadata()
            .upsert_file(
                file_ref("/Orig/a.bin", 14, 1_000, Some(&digest), 800),
                1_000,
            )
            .unwrap();
        store
            .metadata()
            .move_to_trash("/Orig/a.bin", 1_100)
            .unwrap();

        // Even though /Orig/a.bin is in Trash, message 800 still exists in Telegram and dedup finds it.
        let hit = store
            .metadata()
            .find_dedup_target(&digest)
            .unwrap()
            .unwrap();
        assert_eq!(hit.telegram_message_id, 800);

        // New upload creates a File Reference to message 800 -> ref_count becomes 2 (1 active + 1 Trash).
        store
            .metadata()
            .upsert_file(file_ref("/New/b.bin", 14, 1_200, Some(&digest), 800), 1_200)
            .unwrap();
        assert_eq!(store.metadata().message_ref_count(800).unwrap(), 2);

        // Emptying Trash drops ref_count to 1 -> message 800 MUST NOT be deleted!
        let to_delete = store.metadata().empty_trash(1_300).unwrap();
        assert!(to_delete.is_empty());
        assert_eq!(store.metadata().message_ref_count(800).unwrap(), 1);
    }

    #[test]
    fn empty_trash_deduplicates_message_ids_across_multiple_trashed_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DriveStore::open(
            tmp.path().join("acct_multi_trash"),
            DriveStoreConfig::default(),
        )
        .unwrap();

        let digest = hash_bytes(b"twin bytes");
        store
            .metadata()
            .upsert_file(
                file_ref("/Folder/copy1.bin", 10, 1_000, Some(&digest), 901),
                1_000,
            )
            .unwrap();
        store
            .metadata()
            .upsert_file(
                file_ref("/Folder/copy2.bin", 10, 1_001, Some(&digest), 901),
                1_001,
            )
            .unwrap();
        assert_eq!(store.metadata().message_ref_count(901).unwrap(), 2);

        // Soft-delete whole folder -> both copies enter Trash.
        let trashed = store.metadata().move_to_trash("/Folder", 1_200).unwrap();
        assert_eq!(trashed.len(), 3); // folder + 2 files
        assert_eq!(store.metadata().message_ref_count(901).unwrap(), 2);

        // Deleting one trashed file leaves 1 ref in Trash -> must not delete 901 yet.
        let first_file = trashed.iter().find(|t| !t.is_folder).unwrap();
        let del_one = store
            .metadata()
            .permanently_delete_trash_entry(&first_file.id, 1_300)
            .unwrap();
        assert!(del_one.is_empty());
        assert_eq!(store.metadata().message_ref_count(901).unwrap(), 1);

        // Emptying the rest returns 901 exactly once.
        let del_rest = store.metadata().empty_trash(1_400).unwrap();
        assert_eq!(del_rest, vec![901]);
        assert_eq!(store.metadata().message_ref_count(901).unwrap(), 0);
    }

    #[test]
    fn like_wildcards_in_folder_names_do_not_bleed_into_sibling_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            DriveStore::open(tmp.path().join("acct_like"), DriveStoreConfig::default()).unwrap();

        store
            .metadata()
            .upsert_file(
                file_ref("/100%_real/a.txt", 10, 1_000, Some(&"d".repeat(64)), 10),
                1_000,
            )
            .unwrap();
        store
            .metadata()
            .upsert_file(
                file_ref("/1000Xreal/b.txt", 10, 1_000, Some(&"e".repeat(64)), 11),
                1_000,
            )
            .unwrap();

        // Prefix search on /100%_real must NOT match /1000Xreal.
        let scoped = store
            .metadata()
            .search(&SearchQuery {
                path_prefix: Some("/100%_real".to_owned()),
                include_folders: false,
                ..SearchQuery::default()
            })
            .unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].path, "/100%_real/a.txt");

        // Deleting /100%_real must leave /1000Xreal untouched.
        let deleted = store
            .metadata()
            .permanently_delete_active("/100%_real", 1_100)
            .unwrap();
        assert_eq!(deleted, vec![10]);
        assert!(store.metadata().stat("/1000Xreal/b.txt").unwrap().is_some());
    }

    #[test]
    fn caption_recovery_hydrates_searchable_sqlite_store_and_two_way_merge_handles_tombstones() {
        let cap = encode_caption(&CaptionMetadata {
            path: "/Finance/2026/tax.pdf".to_owned(),
            size: Some(8_192),
            modified_at: Some(1_797_334_200_000),
            sha256: Some("f".repeat(64)),
            mime_type: Some("application/pdf".to_owned()),
        })
        .unwrap();

        let report = rebuild_manifest_from_history(
            &[
                ChannelMessage {
                    message_id: 1,
                    file_id: "tg1".to_owned(),
                    file_name: Some("tax.pdf".to_owned()),
                    file_size: 8_192,
                    mime_type: Some("application/pdf".to_owned()),
                    date_ms: 1_797_334_200_000,
                    caption: Some(cap),
                },
                ChannelMessage {
                    message_id: 2,
                    file_id: "tg2".to_owned(),
                    file_name: Some("receipt.png".to_owned()),
                    file_size: 2_048,
                    mime_type: Some("image/png".to_owned()),
                    date_ms: 1_797_334_205_000,
                    caption: None,
                },
            ],
            1_797_334_300_000,
        );

        let tmp = tempfile::tempdir().unwrap();
        let store =
            DriveStore::open(tmp.path().join("acct_recover"), DriveStoreConfig::default()).unwrap();
        store
            .metadata()
            .hydrate_from_manifest(&report.manifest, None)
            .unwrap();

        let inbox = store.metadata().list_dir(INBOX_PATH).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].name, "receipt.png");

        let hits = store
            .metadata()
            .search(&SearchQuery::text("Finance tax"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/Finance/2026/tax.pdf");

        // Two-way merge (no base): newer tombstone removes older file from the other device.
        let local = store.metadata().export_manifest(1_797_334_400_000).unwrap();
        let mut remote = Manifest::empty(1_797_334_500_000);
        remote.revision = 2;
        remote.tombstones.push(Tombstone {
            path: "/Inbox/receipt.png".to_owned(),
            deleted_at: 1_797_334_500_000,
        });
        let merged = Manifest::merge(None, &local, &remote);
        assert!(
            merged
                .manifest
                .files
                .iter()
                .all(|f| f.path != "/Inbox/receipt.png")
        );
        assert!(
            merged
                .manifest
                .files
                .iter()
                .any(|f| f.path == "/Finance/2026/tax.pdf")
        );
    }

    #[test]
    fn content_cache_put_file_stale_disk_cleanup_and_active_handle_wipe_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("downloaded.bin");
        std::fs::write(&src, [7u8; 64]).unwrap();

        let acct_dir = tmp.path().join("acct_cache_file");
        let cfg = DriveStoreConfig {
            content_cache_max_bytes: 50,
            ..DriveStoreConfig::default()
        };
        let store = DriveStore::open(&acct_dir, cfg).unwrap();

        // Small entry fits initially.
        let small = store
            .content_cache()
            .put_bytes(
                "small",
                CacheEntryKind::Thumbnail,
                Some("png"),
                &[1u8; 30],
                1_000,
            )
            .unwrap();
        assert!(small.path.exists());

        // Single oversized file (64 > 50) evicts older entries while preserving the newly cached file.
        let big = store
            .content_cache()
            .put_file("big", CacheEntryKind::File, Some("bin"), &src, 1_100)
            .unwrap();
        assert_eq!(big.evicted, vec![small.path]);
        assert!(big.path.exists());

        // External deletion on disk is cleaned up gracefully on get().
        std::fs::remove_file(&big.path).unwrap();
        assert_eq!(
            store
                .content_cache()
                .get("big", CacheEntryKind::File, 1_200)
                .unwrap(),
            None
        );
        assert_eq!(store.content_cache().stats().unwrap().entry_count, 0);

        // Guard prevents wiping while a cloned handle holds the SQLite connection open.
        let leaked_handle = store.metadata().clone();
        let err = store.wipe_account().unwrap_err();
        assert!(matches!(err, StoreError::InvalidOperation(_)));
        drop(leaked_handle);
        DriveStore::wipe_account_dir(&acct_dir).unwrap();
        assert!(!acct_dir.exists());
    }

    #[test]
    fn search_distinguishes_punctuation_only_from_blank_queries() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _) = sample_hydrated_store(&tmp.path().join("acct_punct"));

        // Non-empty punctuation-only text has zero FTS tokens and must return empty, not all nodes.
        assert!(
            store
                .metadata()
                .search(&SearchQuery::text("!!!"))
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .metadata()
                .search(&SearchQuery::text("---"))
                .unwrap()
                .is_empty()
        );

        // Blank / whitespace-only text applies no text filter (returns matching nodes).
        let all = store.metadata().search(&SearchQuery::text("   ")).unwrap();
        assert!(all.len() >= 3);
    }

    #[test]
    fn folder_rename_preserves_child_file_modified_at_and_fts_date() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            DriveStore::open(tmp.path().join("acct_mtime"), DriveStoreConfig::default()).unwrap();

        let original_ts = 1_736_467_200_000i64; // 2025-01-10T00:00:00Z
        let rename_ts = 1_797_334_200_000i64; // 2026-12-15T...Z
        store
            .metadata()
            .upsert_file(
                file_ref(
                    "/OldDir/Sub/photo.jpg",
                    4_096,
                    original_ts,
                    Some(&"a".repeat(64)),
                    55,
                ),
                original_ts,
            )
            .unwrap();

        store
            .metadata()
            .rename_or_move("/OldDir", "/NewDir", rename_ts)
            .unwrap();

        let moved = store
            .metadata()
            .stat("/NewDir/Sub/photo.jpg")
            .unwrap()
            .unwrap();
        assert_eq!(moved.modified_at, original_ts);

        // FTS5 search by the original 2025-01-10 date still finds the moved file under /NewDir.
        let by_orig_date = store
            .metadata()
            .search(&SearchQuery::text("2025-01-10 photo"))
            .unwrap();
        assert_eq!(by_orig_date.len(), 1);
        assert_eq!(by_orig_date[0].path, "/NewDir/Sub/photo.jpg");

        // Must NOT be indexed under the rename date.
        let by_rename_date = store
            .metadata()
            .search(&SearchQuery::text("2026-12-15 photo"))
            .unwrap();
        assert!(by_rename_date.is_empty());
    }

    #[test]
    fn live_edit_and_upsert_always_derive_name_and_extension_from_canonical_path() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DriveStore::open(
            tmp.path().join("acct_meta_sync"),
            DriveStoreConfig::default(),
        )
        .unwrap();

        store
            .metadata()
            .upsert_file(
                file_ref("/Docs/report.md", 100, 1_000, Some(&"1".repeat(64)), 701),
                1_000,
            )
            .unwrap();

        // Construct new_file with a mismatched path/name/extension (e.g. from temp cache name).
        let mismatched = file_ref(
            "/tmp/cached_temp.tmp",
            120,
            2_000,
            Some(&"2".repeat(64)),
            702,
        );
        let orphaned = store
            .metadata()
            .replace_file_live_edit("/Docs/report.md", mismatched, 2_000)
            .unwrap();
        assert_eq!(orphaned, Some(701));

        let updated = store.metadata().stat("/Docs/report.md").unwrap().unwrap();
        assert_eq!(updated.path, "/Docs/report.md");
        assert_eq!(updated.name, "report.md");
        assert_eq!(updated.extension, "md");
        assert_eq!(updated.telegram_message_id, Some(702));
    }

    #[test]
    fn content_cache_defaults_to_10_gib_and_persists_updated_budget_across_reopen() {
        assert_eq!(DEFAULT_CONTENT_CACHE_MAX_BYTES, 10 * 1024 * 1024 * 1024);

        let tmp = tempfile::tempdir().unwrap();
        let acct = tmp.path().join("acct_budget_persist");
        {
            let store = DriveStore::open(&acct, DriveStoreConfig::default()).unwrap();
            assert_eq!(store.content_cache().max_bytes(), 10 * 1024 * 1024 * 1024);
            store
                .content_cache()
                .set_max_bytes(4 * 1024 * 1024 * 1024)
                .unwrap();
        }

        // Reopening with default config must restore the persisted 4 GiB budget across restarts.
        let reopened = DriveStore::open(&acct, DriveStoreConfig::default()).unwrap();
        assert_eq!(reopened.content_cache().max_bytes(), 4 * 1024 * 1024 * 1024);
    }

    #[test]
    fn content_cache_pinned_entries_survive_lru_eviction_until_freed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DriveStore::open(
            tmp.path().join("acct_pin_lru"),
            DriveStoreConfig {
                content_cache_max_bytes: 100,
                ..DriveStoreConfig::default()
            },
        )
        .unwrap();

        let p1 = store
            .content_cache()
            .put_bytes(
                "msg:1",
                CacheEntryKind::File,
                Some("bin"),
                &[1u8; 60],
                1_000,
            )
            .unwrap();
        assert!(
            store
                .content_cache()
                .set_pinned("msg:1", CacheEntryKind::File, true)
                .unwrap()
        );
        assert!(
            store
                .content_cache()
                .is_pinned("msg:1", CacheEntryKind::File)
                .unwrap()
        );

        // Inserting two unpinned entries pushes total past 100 bytes; oldest unpinned entry evicts,
        // while the older pinned entry MUST survive.
        let p2 = store
            .content_cache()
            .put_bytes(
                "msg:2",
                CacheEntryKind::File,
                Some("bin"),
                &[2u8; 50],
                2_000,
            )
            .unwrap();
        let p3 = store
            .content_cache()
            .put_bytes(
                "msg:3",
                CacheEntryKind::File,
                Some("bin"),
                &[3u8; 50],
                3_000,
            )
            .unwrap();

        assert!(p1.path.is_file(), "pinned file must survive LRU eviction");
        assert!(!p2.path.is_file(), "oldest unpinned file should be evicted");
        assert!(p3.path.is_file(), "newest entry should remain cached");

        // Even shrinking max_bytes below pinned size must never evict a pinned entry.
        let evicted = store.content_cache().set_max_bytes(10).unwrap();
        assert!(evicted.contains(&p3.path));
        assert!(p1.path.is_file(), "pinned file must survive budget shrink");
        assert_eq!(store.content_cache().stats().unwrap().pinned_bytes, 60);

        // Explicit Free up space removes disk bytes and clears pinned status.
        assert!(
            store
                .content_cache()
                .free_up_space("msg:1", CacheEntryKind::File)
                .unwrap()
        );
        assert!(!p1.path.is_file());
        assert!(
            !store
                .content_cache()
                .is_pinned("msg:1", CacheEntryKind::File)
                .unwrap()
        );
        assert_eq!(store.content_cache().stats().unwrap().total_bytes, 0);
    }
}
