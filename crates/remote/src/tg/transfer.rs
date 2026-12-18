//! Offline-capable browsing/search/Content Cache reads, online-only structural mutations with
//! virtual Trash & ref-counted Telegram deletion, SHA-256 deduplicated uploads, durable Upload
//! Queue worker with backoff, and live-edit save-back (ADR-0001, ADR-0002, ADR-0003, ADR-0005).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use arke_core::{Entry, EntryKind};

use crate::error::{RemoteError, RemoteResult};
use crate::hub::TransferSink;
use crate::tg::sync::{cache_key_for_node, document_file_id};
use crate::tg::{
    INBOX_PATH, QueueStepOutcome, TRASH_PATH, TelegramDrive, UploadOutcome, node_to_entry,
    normalize_drive_path, now_epoch_ms, trash_entry_to_entry,
};
use crate::tg_ffi::{
    DownloadOptions, TdError, UploadDocumentRequest, UploadProgressObserver, validate_file_size,
};
use crate::tg_store::{
    CacheEntryKind, CaptionMetadata, CollisionPolicy, DriveNode, EnqueueUpload, FileReference,
    SearchQuery, TrashEntry, UploadJob, encode_caption, hash_file, normalize_non_root_path,
};

/// Chunk size for streaming cached files into callers and staging uploads.
const IO_CHUNK: usize = 256 * 1024;

/// Base exponential backoff (ms) for transient upload failures (non-`FLOOD_WAIT`).
const BASE_RETRY_BACKOFF_MS: u64 = 2_000;

/// Cap for exponential upload retry backoff (5 minutes).
const MAX_RETRY_BACKOFF_MS: u64 = 300_000;

impl TelegramDrive {
    // ─── Offline-capable browsing, search, and Content Cache reads ────────────────────────────

    /// Returns stored bytes and item counts for ARC Drive, Inbox, and Trash.
    pub fn storage_stats(&self) -> RemoteResult<crate::tg_store::ArcDriveStorageStats> {
        self.with_store(|store| Ok(store.metadata().storage_stats()?))
    }

    /// Lists entries in `drive_path` directly from the offline SQLite Metadata Cache.
    ///
    /// Supports normal folders, virtual `/Inbox`, and virtual `/.trash`.
    pub fn list_dir(&self, drive_path: &str) -> RemoteResult<Vec<Entry>> {
        let canonical = normalize_drive_path(drive_path)?;
        if canonical == TRASH_PATH {
            let trash = self.list_trash()?;
            return Ok(trash.iter().map(trash_entry_to_entry).collect());
        }

        self.with_store(|store| {
            let meta = store.metadata();
            if canonical == INBOX_PATH {
                let nodes = meta.list_dir(INBOX_PATH)?;
                return Ok(nodes.iter().map(node_to_entry).collect());
            }

            let Some(folder) = meta.stat(&canonical)? else {
                return Err(RemoteError::NotFound);
            };
            if !folder.is_folder {
                return Err(RemoteError::Server(format!("not a folder: {canonical}")));
            }
            let nodes = meta.list_dir(&canonical)?;
            Ok(nodes.iter().map(node_to_entry).collect())
        })
    }

    /// Returns all entries currently held in virtual Trash (offline-capable).
    pub fn list_trash(&self) -> RemoteResult<Vec<TrashEntry>> {
        self.with_store(|store| Ok(store.metadata().list_trash()?))
    }

    /// Returns metadata for `drive_path` directly from the offline SQLite Metadata Cache.
    pub fn stat(&self, drive_path: &str) -> RemoteResult<Entry> {
        let canonical = normalize_drive_path(drive_path)?;
        if canonical == TRASH_PATH {
            return Ok(Entry::new(".trash", EntryKind::Dir, 0, None, 0));
        }
        if let Some(trash_sub) = canonical.strip_prefix("/.trash/") {
            let entries = self.list_trash()?;
            let found = entries
                .iter()
                .find(|e| e.id == trash_sub || leaf_name(&e.original_path) == trash_sub)
                .ok_or(RemoteError::NotFound)?;
            return Ok(trash_entry_to_entry(found));
        }

        self.with_store(|store| {
            if let Some(node) = store.metadata().stat(&canonical)? {
                return Ok(node_to_entry(&node));
            }
            if canonical == INBOX_PATH {
                return Ok(Entry::new("Inbox", EntryKind::Dir, 0, None, 0));
            }
            Err(RemoteError::NotFound)
        })
    }

    /// Returns the full SQLite [`DriveNode`] record for `drive_path` (offline-capable).
    pub fn stat_node(&self, drive_path: &str) -> RemoteResult<Option<DriveNode>> {
        let canonical = normalize_drive_path(drive_path)?;
        self.with_store(|store| Ok(store.metadata().stat(&canonical)?))
    }

    /// Lists all active descendant files and folders beneath `drive_path` from the offline
    /// SQLite `Metadata Cache`.
    pub fn list_subtree(&self, drive_path: &str) -> RemoteResult<Vec<DriveNode>> {
        let canonical = normalize_drive_path(drive_path)?;
        self.with_store(|store| Ok(store.metadata().list_subtree(&canonical)?))
    }

    /// Searches the local SQLite FTS5 index offline (ADR-0002).
    pub fn search(&self, query: &SearchQuery) -> RemoteResult<Vec<DriveNode>> {
        self.with_store(|store| Ok(store.metadata().search(query)?))
    }

    /// Returns thumbnail bytes for `drive_path`:
    /// 1. Cached `CacheEntryKind::Thumbnail` hit in `ContentCache`.
    /// 2. For decodable images (`<= 32 MiB`), cached `CacheEntryKind::File` hit in `ContentCache`.
    /// 3. When online and signed in, downloads Telegram's tiny `document.thumbnail` (if any) into
    ///    `CacheEntryKind::Thumbnail`, or falls back to caching small images (`<= 12 MiB`).
    pub fn thumbnail(&self, drive_path: &str) -> RemoteResult<Option<Vec<u8>>> {
        const MAX_LOCAL_IMAGE_THUMB: u64 = 32 * 1024 * 1024;
        const MAX_REMOTE_IMAGE_FALLBACK: u64 = 12 * 1024 * 1024;

        let canonical = normalize_drive_path(drive_path)?;
        let now_ms = now_epoch_ms();
        let lookup = self.with_store(|store| {
            let Some(node) = store.metadata().stat(&canonical)? else {
                return Ok(None);
            };
            if node.is_folder {
                return Ok(None);
            }
            let Some(key) = cache_key_for_node(&node) else {
                return Ok(None);
            };
            if let Some(thumb) =
                store
                    .content_cache()
                    .get(&key, CacheEntryKind::Thumbnail, now_ms)?
            {
                return Ok(Some((node, key, Some(thumb))));
            }
            if is_previewable_image(&node.extension)
                && node.size <= MAX_LOCAL_IMAGE_THUMB
                && let Some(file_hit) =
                    store
                        .content_cache()
                        .get(&key, CacheEntryKind::File, now_ms)?
            {
                return Ok(Some((node, key, Some(file_hit))));
            }
            Ok(Some((node, key, None)))
        })?;

        let Some((node, key, cached)) = lookup else {
            return Ok(None);
        };
        if let Some(path) = cached {
            return Ok(Some(fs::read(path)?));
        }

        if self.require_ready().is_err() {
            return Ok(None);
        }
        if let Some(proxy) = self.remote_proxy() {
            return proxy.thumbnail(&canonical);
        }
        let Some(msg_id) = node.telegram_message_id.filter(|&id| id > 0) else {
            return Ok(None);
        };

        let client = self.local_client()?;
        let channel = self.ensure_drive_channel()?;
        let Ok(msg) = client.get_message(channel.chat_id, msg_id) else {
            return Ok(None);
        };
        if let Some(thumb_file) = msg.document().and_then(|d| d.thumbnail_file.as_deref()) {
            let local_path = if thumb_file.local.is_downloading_completed
                && let Some(p) = &thumb_file.local.path
                && p.is_file()
            {
                Some(p.clone())
            } else {
                client
                    .download_file(DownloadOptions::full_sync(thumb_file.id))
                    .ok()
                    .and_then(|f| f.local.path)
            };
            if let Some(path) = local_path
                && let Ok(bytes) = fs::read(&path)
            {
                let _ = self.with_store(|store| {
                    let _ = store.content_cache().put_bytes(
                        &key,
                        CacheEntryKind::Thumbnail,
                        Some("jpg"),
                        &bytes,
                        now_ms,
                    );
                    Ok(())
                });
                return Ok(Some(bytes));
            }
        }

        if is_previewable_image(&node.extension)
            && node.size > 0
            && node.size <= MAX_REMOTE_IMAGE_FALLBACK
            && let Ok(path) = self.ensure_file_cached(&node, now_ms)
            && let Ok(bytes) = fs::read(path)
        {
            return Ok(Some(bytes));
        }

        Ok(None)
    }

    /// Returns `true` if any unfinished `Upload Queue` job targets `drive_path` or a descendant.
    pub fn has_pending_uploads_under(&self, drive_path: &str) -> RemoteResult<bool> {
        let canonical = crate::tg_store::normalize_path(drive_path)?;
        self.with_store(|store| Ok(store.upload_queue().has_pending_under_prefix(&canonical)?))
    }

    /// Performs a fast, read-only SQLite + disk probe of `Metadata Cache`, `Content Cache`, and
    /// `Upload Queue` for `drive_path` without network I/O or LRU mutation.
    pub fn shell_path_status(
        &self,
        drive_path: &str,
    ) -> RemoteResult<crate::tg::DrivePathSyncStatus> {
        let canonical = crate::tg_store::normalize_path(drive_path)?;
        self.with_store(|store| {
            let queue = store.upload_queue().prefix_queue_status(&canonical)?;
            if canonical == "/" {
                let descendants = store.metadata().list_subtree("/")?;
                let all_cached_locally =
                    are_descendant_files_cached_readonly(store.content_cache(), &descendants)?;
                return Ok(crate::tg::DrivePathSyncStatus {
                    presence: crate::tg::DriveNodePresence::Folder { all_cached_locally },
                    queue,
                });
            }
            let Some(node) = store.metadata().stat(&canonical)? else {
                return Ok(crate::tg::DrivePathSyncStatus {
                    presence: crate::tg::DriveNodePresence::Missing,
                    queue,
                });
            };
            let presence = if node.is_folder {
                let descendants = store.metadata().list_subtree(&canonical)?;
                let all_cached_locally =
                    are_descendant_files_cached_readonly(store.content_cache(), &descendants)?;
                crate::tg::DriveNodePresence::Folder { all_cached_locally }
            } else {
                crate::tg::DriveNodePresence::File {
                    cached_locally: is_node_cached_readonly(store.content_cache(), &node),
                }
            };
            Ok(crate::tg::DrivePathSyncStatus { presence, queue })
        })
    }

    /// Hydrates and pins a single file OR every active file beneath a folder `drive_path` in the
    /// `Content Cache` (`Pin to device`) so automatic LRU eviction never removes them.
    pub fn pin_to_device_recursive(&self, drive_path: &str) -> RemoteResult<usize> {
        let canonical = crate::tg_store::normalize_path(drive_path)?;
        if canonical != "/" {
            let node = self.stat_node(&canonical)?.ok_or(RemoteError::NotFound)?;
            if !node.is_folder {
                let _ = self.pin_to_device(&canonical)?;
                return Ok(1);
            }
        }
        let descendants = self.list_subtree(&canonical)?;
        let mut pinned = 0usize;
        for child in descendants {
            if !child.is_folder {
                let _ = self.pin_to_device(&child.path)?;
                pinned += 1;
            }
        }
        Ok(pinned)
    }

    /// Evicts cached bytes for a single file OR every active file beneath a folder `drive_path`
    /// (`Free up space`), refusing all-or-nothing if any file in the target subtree has pending
    /// uploads or unsynced local cached edits.
    pub fn free_up_space_recursive(&self, drive_path: &str) -> RemoteResult<usize> {
        let canonical = crate::tg_store::normalize_path(drive_path)?;
        if self.has_pending_uploads_under(&canonical)? {
            return Err(RemoteError::Server(format!(
                "cannot free up space for '{canonical}': unsynced uploads are still pending in the Upload Queue"
            )));
        }
        let targets: Vec<DriveNode> = if canonical == "/" {
            self.list_subtree("/")?
                .into_iter()
                .filter(|n| !n.is_folder)
                .collect()
        } else {
            let node = self.stat_node(&canonical)?.ok_or(RemoteError::NotFound)?;
            if node.is_folder {
                self.list_subtree(&canonical)?
                    .into_iter()
                    .filter(|n| !n.is_folder)
                    .collect()
            } else {
                vec![node]
            }
        };

        // Pre-verify every file in the subtree before evicting a single byte so dirty files never
        // cause partial eviction.
        for file_node in &targets {
            self.verify_cached_file_clean(file_node)?;
        }

        let mut evicted = 0usize;
        for file_node in &targets {
            if self.evict_verified_file(file_node)? {
                evicted += 1;
            }
        }
        Ok(evicted)
    }

    /// Ensures `drive_path` is downloaded into the Content Cache and pins it (`Pin to device`) so
    /// automatic LRU eviction never removes it.
    pub fn pin_to_device(&self, drive_path: &str) -> RemoteResult<PathBuf> {
        let canonical = normalize_non_root_path(drive_path)?;
        let node = self.require_file_node(&canonical)?;
        if node.size > 0 && node.telegram_message_id.unwrap_or(0) <= 0 {
            return Err(RemoteError::Server(format!(
                "cannot pin '{canonical}': file has not finished uploading to Drive Channel yet"
            )));
        }
        let path = self.ensure_file_cached(&node, now_epoch_ms())?;
        if let Some(cache_key) = cache_key_for_node(&node) {
            self.with_store(|store| {
                let _ =
                    store
                        .content_cache()
                        .pin_path(&canonical, &cache_key, CacheEntryKind::File)?;
                Ok(())
            })?;
        }
        Ok(path)
    }

    /// Returns `true` when `drive_path` is currently cached locally and pinned (`Pin to device`).
    pub fn is_pinned(&self, drive_path: &str) -> RemoteResult<bool> {
        let canonical = normalize_non_root_path(drive_path)?;
        let node = self.require_file_node(&canonical)?;
        let Some(cache_key) = cache_key_for_node(&node) else {
            return Ok(false);
        };
        self.with_store(|store| {
            Ok(store.content_cache().is_path_pinned(
                &canonical,
                &cache_key,
                CacheEntryKind::File,
            )?)
        })
    }

    /// Evicts `drive_path`'s local cached bytes (`Free up space`) while keeping its `Metadata
    /// Cache` entry intact. Refuses to evict when unfinished edits for `drive_path` are pending in
    /// the durable `Upload Queue` or when local cached bytes differ from the synced SHA-256 hash
    /// (for example during the 2–3s live-edit debounce window).
    pub fn free_up_space(&self, drive_path: &str) -> RemoteResult<bool> {
        let canonical = normalize_non_root_path(drive_path)?;
        let node = self.require_file_node(&canonical)?;
        self.verify_cached_file_clean(&node)?;
        self.evict_verified_file(&node)
    }

    fn verify_cached_file_clean(&self, node: &DriveNode) -> RemoteResult<()> {
        self.with_store(|store| {
            if store.upload_queue().has_pending_for_path(&node.path)? {
                return Err(RemoteError::Server(format!(
                    "cannot free up space for '{}': unsynced changes are still pending in the Upload Queue",
                    node.path
                )));
            }
            let Some(cache_key) = cache_key_for_node(node) else {
                return Ok(());
            };
            if let Some(expected_sha) = node.sha256.as_deref()
                && let Some(cached_path) =
                    store
                        .content_cache()
                        .get(&cache_key, CacheEntryKind::File, now_epoch_ms())?
            {
                let disk_sha = crate::tg_store::hash_file(&cached_path)?;
                if disk_sha != expected_sha {
                    return Err(RemoteError::Server(format!(
                        "cannot free up space for '{}': local cached file has unsynced edits",
                        node.path
                    )));
                }
            }
            Ok(())
        })
    }

    fn evict_verified_file(&self, node: &DriveNode) -> RemoteResult<bool> {
        let Some(cache_key) = cache_key_for_node(node) else {
            return Ok(false);
        };
        self.with_store(|store| {
            Ok(store.content_cache().free_up_space_for_path(
                &node.path,
                &cache_key,
                CacheEntryKind::File,
            )?)
        })
    }

    /// Updates and persists the per-account Content Cache disk budget in bytes, evicting unpinned
    /// LRU entries immediately if total usage exceeds `max_bytes`.
    pub fn set_content_cache_max_bytes(&self, max_bytes: u64) -> RemoteResult<Vec<PathBuf>> {
        let evicted =
            self.with_store(|store| Ok(store.content_cache().set_max_bytes(max_bytes)?))?;
        if let Some(proxy) = self.remote_proxy() {
            let _ = proxy.set_content_cache_budget(max_bytes);
        }
        Ok(evicted)
    }

    /// Returns `true` when `drive_path`'s bytes are already present on disk in the `Content Cache`
    /// (allowing callers to distinguish local cache hits from remote Telegram downloads).
    pub fn is_file_cached(&self, drive_path: &str) -> bool {
        let Ok(canonical) = normalize_non_root_path(drive_path) else {
            return false;
        };
        let Ok(node) = self.require_file_node(&canonical) else {
            return false;
        };
        let Some(cache_key) = cache_key_for_node(&node) else {
            return node.size == 0;
        };
        self.with_store(|store| {
            Ok(store
                .content_cache()
                .get(&cache_key, CacheEntryKind::File, now_epoch_ms())?
                .is_some())
        })
        .unwrap_or(false)
    }

    /// Ensures `drive_path` is present in the bounded LRU Content Cache (serving cache hits
    /// offline and downloading from Telegram on cache miss) and returns its writable disk path.
    pub fn fetch_to_cache(&self, drive_path: &str, max: u64) -> RemoteResult<PathBuf> {
        let canonical = normalize_non_root_path(drive_path)?;
        let node = self.require_file_node(&canonical)?;
        if node.size > max {
            return Err(RemoteError::TooLarge);
        }
        self.ensure_file_cached(&node, now_epoch_ms())
    }

    /// Streams `drive_path` into `out`, served from the bounded LRU Content Cache (offline-capable
    /// on cache hit; downloads from Telegram on miss).
    ///
    /// Returns a clear diagnostic error if the underlying Telegram message was manually deleted
    /// outside ARC Drive.
    pub fn download_to(
        &self,
        drive_path: &str,
        out: &mut dyn Write,
        sink: &dyn TransferSink,
    ) -> RemoteResult<()> {
        if sink.cancelled() {
            return Err(RemoteError::Cancelled);
        }
        let canonical = normalize_non_root_path(drive_path)?;
        let node = self.require_file_node(&canonical)?;
        let cached_path = self.ensure_file_cached(&node, now_epoch_ms())?;

        let mut file = File::open(&cached_path)?;
        let mut buf = vec![0u8; IO_CHUNK];
        loop {
            if sink.cancelled() {
                return Err(RemoteError::Cancelled);
            }
            let n = file.read(&mut buf)?;
            if n == 0 {
                return Ok(());
            }
            out.write_all(&buf[..n])?;
            sink.add_bytes(n as u64);
        }
    }

    /// Reads up to `len` leading bytes of `drive_path`, backed by the bounded LRU Content Cache.
    pub fn read_head(&self, drive_path: &str, len: u64) -> RemoteResult<Vec<u8>> {
        let canonical = normalize_non_root_path(drive_path)?;
        let node = self.require_file_node(&canonical)?;
        let cached_path = self.ensure_file_cached(&node, now_epoch_ms())?;

        let file = File::open(&cached_path)?;
        let mut out = Vec::new();
        file.take(len).read_to_end(&mut out)?;
        Ok(out)
    }

    // ─── Online-only structural mutations & virtual Trash (ADR-0002, ADR-0005) ────────────────

    /// Creates a folder (online-only in v1 per ADR-0002).
    pub fn mkdir(&self, drive_path: &str) -> RemoteResult<()> {
        self.mkdir_at(drive_path, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::mkdir`] for testing.
    pub fn mkdir_at(&self, drive_path: &str, now_ms: i64) -> RemoteResult<()> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.mkdir_at(drive_path, now_ms);
        }
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        self.with_store(|store| {
            let _ = store.metadata().create_folder(&canonical, now_ms)?;
            Ok(())
        })?;
        let _ = self.maybe_flush_manifest_at(now_ms)?;
        Ok(())
    }

    /// Renames or moves a file or folder subtree (online-only in v1 per ADR-0002).
    pub fn rename(&self, from_path: &str, to_path: &str) -> RemoteResult<()> {
        self.rename_at(from_path, to_path, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::rename`] for testing.
    pub fn rename_at(&self, from_path: &str, to_path: &str, now_ms: i64) -> RemoteResult<()> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.rename_at(from_path, to_path, now_ms);
        }
        let from = normalize_non_root_path(from_path)?;
        let to = normalize_non_root_path(to_path)?;
        reject_virtual_trash_path(&from)?;
        reject_virtual_trash_path(&to)?;
        self.with_store(|store| {
            store.metadata().rename_or_move(&from, &to, now_ms)?;
            Ok(())
        })?;
        let _ = self.maybe_flush_manifest_at(now_ms)?;
        Ok(())
    }

    /// Soft-deletes an active file or folder subtree into virtual Trash (online-only).
    ///
    /// Telegram messages remain intact and reference-counted while in Trash (ADR-0005).
    pub fn move_to_trash(&self, drive_path: &str) -> RemoteResult<Vec<TrashEntry>> {
        self.move_to_trash_at(drive_path, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::move_to_trash`] for testing.
    pub fn move_to_trash_at(&self, drive_path: &str, now_ms: i64) -> RemoteResult<Vec<TrashEntry>> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.move_to_trash_at(drive_path, now_ms);
        }
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        let trashed =
            self.with_store(|store| Ok(store.metadata().move_to_trash(&canonical, now_ms)?))?;
        let _ = self.maybe_flush_manifest_at(now_ms)?;
        Ok(trashed)
    }

    /// Restores a virtual Trash entry back to its original path or `target_path_override`
    /// (online-only).
    pub fn restore_from_trash(
        &self,
        trash_id: &str,
        target_path_override: Option<&str>,
    ) -> RemoteResult<DriveNode> {
        self.restore_from_trash_at(trash_id, target_path_override, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::restore_from_trash`] for testing.
    pub fn restore_from_trash_at(
        &self,
        trash_id: &str,
        target_path_override: Option<&str>,
        now_ms: i64,
    ) -> RemoteResult<DriveNode> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.restore_from_trash_at(trash_id, target_path_override, now_ms);
        }
        if let Some(override_path) = target_path_override {
            let norm = normalize_non_root_path(override_path)?;
            reject_virtual_trash_path(&norm)?;
        }
        let restored = self.with_store(|store| {
            Ok(store
                .metadata()
                .restore_from_trash(trash_id, target_path_override, now_ms)?)
        })?;
        let _ = self.maybe_flush_manifest_at(now_ms)?;
        Ok(restored)
    }

    /// Permanently deletes a single virtual Trash entry, invoking TDLib `deleteMessages` ONLY for
    /// `message_id`s whose active+Trash reference count hit zero (ADR-0005).
    pub fn permanently_delete_trash_entry(&self, trash_id: &str) -> RemoteResult<Vec<i64>> {
        self.permanently_delete_trash_entry_at(trash_id, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::permanently_delete_trash_entry`] for testing.
    pub fn permanently_delete_trash_entry_at(
        &self,
        trash_id: &str,
        now_ms: i64,
    ) -> RemoteResult<Vec<i64>> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.permanently_delete_trash_entry_at(trash_id, now_ms);
        }
        let channel = self.ensure_drive_channel()?;
        let unreferenced = self.with_store(|store| {
            Ok(store
                .metadata()
                .permanently_delete_trash_entry(trash_id, now_ms)?)
        })?;
        self.delete_unreferenced_messages(channel.chat_id, &unreferenced)?;
        let _ = self.maybe_flush_manifest_at(now_ms)?;
        Ok(unreferenced)
    }

    /// Empties the entire virtual Trash, invoking TDLib `deleteMessages` ONLY for `message_id`s
    /// whose active+Trash reference count hit zero (ADR-0005).
    pub fn empty_trash(&self) -> RemoteResult<Vec<i64>> {
        self.empty_trash_at(now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::empty_trash`] for testing.
    pub fn empty_trash_at(&self, now_ms: i64) -> RemoteResult<Vec<i64>> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.empty_trash_at(now_ms);
        }
        let channel = self.ensure_drive_channel()?;
        let unreferenced = self.with_store(|store| Ok(store.metadata().empty_trash(now_ms)?))?;
        self.delete_unreferenced_messages(channel.chat_id, &unreferenced)?;
        let _ = self.maybe_flush_manifest_at(now_ms)?;
        Ok(unreferenced)
    }

    /// Purges virtual `Trash` entries older than 30 days ([`crate::tg::TRASH_RETENTION_MS`]),
    /// deleting messages from the `Drive Channel` only when their active+Trash `File Reference`
    /// count reaches zero.
    pub fn purge_expired_trash(&self) -> RemoteResult<crate::tg::TrashPurgeReport> {
        self.purge_expired_trash_at(now_epoch_ms(), crate::tg::TRASH_RETENTION_MS)
    }

    /// Deterministic timestamp and retention-window variant of [`Self::purge_expired_trash`].
    pub fn purge_expired_trash_at(
        &self,
        now_ms: i64,
        retention_ms: i64,
    ) -> RemoteResult<crate::tg::TrashPurgeReport> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.purge_expired_trash_at(now_ms, retention_ms);
        }
        let channel = self.ensure_drive_channel()?;
        let cutoff_ms = now_ms.saturating_sub(retention_ms);
        let summary = self
            .with_store(|store| Ok(store.metadata().purge_expired_trash(cutoff_ms, now_ms)?))?;
        self.delete_unreferenced_messages(channel.chat_id, &summary.unreferenced_message_ids)?;
        if summary.purged_entries > 0 {
            let _ = self.maybe_flush_manifest_at(now_ms)?;
        }
        Ok(crate::tg::TrashPurgeReport {
            purged_entries: summary.purged_entries,
            deleted_message_ids: summary.unreferenced_message_ids,
        })
    }

    /// Returns the Unix epoch ms of the most recent automated `Trash` retention sweep (`0` if never run).
    pub fn last_trash_purge_at(&self) -> RemoteResult<i64> {
        self.with_store(|store| Ok(store.metadata().last_trash_purge_at()?))
    }

    /// Permanently deletes an active file or folder subtree without placing it in Trash, invoking
    /// TDLib `deleteMessages` ONLY for `message_id`s whose active+Trash reference count hit zero
    /// (ADR-0005).
    pub fn permanent_delete(&self, drive_path: &str) -> RemoteResult<Vec<i64>> {
        self.permanent_delete_at(drive_path, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::permanent_delete`] for testing.
    pub fn permanent_delete_at(&self, drive_path: &str, now_ms: i64) -> RemoteResult<Vec<i64>> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.permanent_delete_at(drive_path, now_ms);
        }
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        let channel = self.ensure_drive_channel()?;
        let unreferenced = self.with_store(|store| {
            Ok(store
                .metadata()
                .permanently_delete_active(&canonical, now_ms)?)
        })?;
        self.delete_unreferenced_messages(channel.chat_id, &unreferenced)?;
        let _ = self.maybe_flush_manifest_at(now_ms)?;
        Ok(unreferenced)
    }

    /// Unified delete entry point for [`crate::Remotes::delete`]: soft-deletes active Drive paths
    /// to virtual Trash, or permanently deletes an entry addressed under `/.trash/<id-or-name>`.
    pub fn delete_path(&self, drive_path: &str) -> RemoteResult<()> {
        let canonical = normalize_non_root_path(drive_path)?;
        if let Some(trash_sub) = canonical.strip_prefix("/.trash/") {
            let entries = self.list_trash()?;
            let found = entries
                .iter()
                .find(|e| e.id == trash_sub || leaf_name(&e.original_path) == trash_sub)
                .ok_or(RemoteError::NotFound)?;
            let _ = self.permanently_delete_trash_entry(&found.id)?;
            return Ok(());
        }
        let _ = self.move_to_trash(&canonical)?;
        Ok(())
    }

    // ─── Local-first writable virtual drive mutations (sync via Manifest / Upload Queue) ──────

    /// Returns the per-account local staging directory used for writable virtual drive edits.
    pub fn vfs_staging_dir(&self) -> PathBuf {
        self.config.account_dir.join("vfs_staging")
    }

    /// Creates a folder immediately in the local `Metadata Cache` (works offline and online;
    /// flushes the `Manifest` best-effort when online and `Ready`).
    pub fn vfs_mkdir(&self, drive_path: &str) -> RemoteResult<DriveNode> {
        let now_ms = now_epoch_ms();
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        let node =
            self.with_store(|store| Ok(store.metadata().create_folder(&canonical, now_ms)?))?;
        self.best_effort_flush_manifest(now_ms);
        Ok(node)
    }

    /// Creates or opens a file entry immediately in the local `Metadata Cache` for writable VFS
    /// operations before debounced upload completes.
    pub fn vfs_create_file(&self, drive_path: &str, create_new: bool) -> RemoteResult<DriveNode> {
        let now_ms = now_epoch_ms();
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        let node = self.with_store(|store| {
            if let Some(existing) = store.metadata().stat(&canonical)? {
                if existing.is_folder || create_new {
                    return Err(RemoteError::Exists);
                }
                return Ok(store
                    .metadata()
                    .update_file_local_metadata(&canonical, 0, now_ms)?);
            }
            let placeholder =
                FileReference::new(&canonical, 0, now_ms, None, 0, "pending".to_owned(), None)?;
            let _ = store.metadata().upsert_file(placeholder, now_ms)?;
            store
                .metadata()
                .stat(&canonical)?
                .ok_or(RemoteError::NotFound)
        })?;
        Ok(node)
    }

    /// Updates a file's local `size` and `modified_at` immediately in the `Metadata Cache` while
    /// preserving its last-synced remote `sha256` for conflict detection and dirty checks.
    pub fn vfs_update_file_metadata(
        &self,
        drive_path: &str,
        size: u64,
        modified_at_ms: i64,
    ) -> RemoteResult<DriveNode> {
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        self.with_store(|store| {
            Ok(store
                .metadata()
                .update_file_local_metadata(&canonical, size, modified_at_ms)?)
        })
    }

    /// Renames or moves a file or folder subtree immediately in the local `Metadata Cache` (works
    /// offline and online; flushes the `Manifest` best-effort when online and `Ready`).
    pub fn vfs_rename(&self, from_path: &str, to_path: &str) -> RemoteResult<()> {
        let now_ms = now_epoch_ms();
        let from = normalize_non_root_path(from_path)?;
        let to = normalize_non_root_path(to_path)?;
        reject_virtual_trash_path(&from)?;
        reject_virtual_trash_path(&to)?;
        self.with_store(|store| {
            store.metadata().rename_or_move(&from, &to, now_ms)?;
            Ok(())
        })?;
        self.best_effort_flush_manifest(now_ms);
        Ok(())
    }

    /// Moves a file or folder subtree into 30-day virtual `Trash` immediately in the local
    /// `Metadata Cache` (never permanently deletes; flushes `Manifest` best-effort when ready).
    pub fn vfs_move_to_trash(&self, drive_path: &str) -> RemoteResult<Vec<TrashEntry>> {
        let now_ms = now_epoch_ms();
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        let trashed =
            self.with_store(|store| Ok(store.metadata().move_to_trash(&canonical, now_ms)?))?;
        self.best_effort_flush_manifest(now_ms);
        Ok(trashed)
    }

    /// Restores the most recent virtual `Trash` entries matching `drive_path` (including all
    /// trashed descendants when `drive_path` was a folder) immediately in the local `Metadata
    /// Cache` (works offline and online; flushes `Manifest` best-effort when ready).
    pub fn vfs_restore_from_trash_by_path(&self, drive_path: &str) -> RemoteResult<usize> {
        let now_ms = now_epoch_ms();
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        let prefix = format!("{canonical}/");
        let restored_count = self.with_store(|store| {
            let entries = store.metadata().list_trash()?;
            let mut latest_by_path: std::collections::BTreeMap<String, TrashEntry> =
                std::collections::BTreeMap::new();
            for entry in entries {
                if entry.original_path == canonical || entry.original_path.starts_with(&prefix) {
                    let replace = latest_by_path
                        .get(&entry.original_path)
                        .is_none_or(|prev| entry.deleted_at >= prev.deleted_at);
                    if replace {
                        latest_by_path.insert(entry.original_path.clone(), entry);
                    }
                }
            }
            // Restore shallowest-first (folders before nested files).
            let mut ordered: Vec<TrashEntry> = latest_by_path.into_values().collect();
            ordered.sort_by(|a, b| {
                b.is_folder
                    .cmp(&a.is_folder)
                    .then_with(|| a.original_path.len().cmp(&b.original_path.len()))
            });
            let mut count = 0usize;
            for entry in ordered {
                let _ = store
                    .metadata()
                    .restore_from_trash(&entry.id, None, now_ms)?;
                count += 1;
            }
            Ok(count)
        })?;
        if restored_count > 0 {
            self.best_effort_flush_manifest(now_ms);
        }
        Ok(restored_count)
    }

    /// Looks up an existing active or `Trash` `File Reference` matching `sha256` so identical
    /// uploads skip network byte transfer (ADR-0005).
    pub fn find_dedup_target(
        &self,
        sha256: &str,
    ) -> RemoteResult<Option<crate::tg_store::DedupMatch>> {
        self.with_store(|store| Ok(store.metadata().find_dedup_target(sha256)?))
    }

    /// Upserts a [`FileReference`] directly into the local `Metadata Cache`, returning any
    /// superseded `telegram_message_id` whose active+Trash ref-count hit zero.
    pub fn upsert_file_reference(&self, file: FileReference) -> RemoteResult<Option<i64>> {
        let now_ms = now_epoch_ms();
        self.with_store(|store| Ok(store.metadata().upsert_file(file, now_ms)?))
    }

    /// Links `drive_path` to an existing deduplicated `File Reference` matching `sha256` without
    /// uploading any bytes to Telegram when doing so will not orphan an uncleaned remote message.
    ///
    /// Returns `Ok(Some(telegram_message_id))` when linked immediately, or `Ok(None)` when no
    /// dedup match exists (or when the file replaces a different remote message that should go
    /// through the `Upload Queue` to clean up the superseded message).
    pub fn vfs_link_dedup_file(
        &self,
        drive_path: &str,
        local_path: &Path,
        sha256: &str,
        size: u64,
        mtime_ms: i64,
    ) -> RemoteResult<Option<i64>> {
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        let now_ms = now_epoch_ms();

        let linked = self.with_store(|store| {
            let Some(hit) = store.metadata().find_dedup_target(sha256)? else {
                return Ok(None);
            };
            // If replacing an existing synced message that differs from the dedup target, let
            // the Upload Queue handle it so the superseded message can be deleted if orphaned.
            if let Some(existing) = store.metadata().stat(&canonical)?
                && let Some(old_msg) = existing.telegram_message_id
                && old_msg > 0
                && old_msg != hit.telegram_message_id
            {
                return Ok(None);
            }
            let file_ref = FileReference::new(
                &canonical,
                size,
                mtime_ms,
                Some(sha256.to_owned()),
                hit.telegram_message_id,
                hit.telegram_file_id,
                None,
            )?;
            let ext = (!file_ref.extension.is_empty()).then(|| file_ref.extension.clone());
            let _ = store.metadata().upsert_file(file_ref, now_ms)?;
            let _ = store.content_cache().put_file(
                sha256,
                CacheEntryKind::File,
                ext.as_deref(),
                local_path,
                now_ms,
            );
            Ok(Some(hit.telegram_message_id))
        })?;

        if linked.is_some() {
            self.best_effort_flush_manifest(now_ms);
        }
        Ok(linked)
    }

    /// Copies `local_path` into a durable per-account upload staging snapshot so subsequent edits
    /// to a live VFS staging file never race with an in-flight `Upload Queue` transfer.
    pub fn vfs_stage_upload_snapshot(&self, local_path: &Path) -> RemoteResult<PathBuf> {
        let ext = local_path
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty())
            .unwrap_or("bin");
        let dest = self.next_staging_path(ext);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(local_path, &dest)?;
        Ok(dest)
    }

    fn best_effort_flush_manifest(&self, now_ms: i64) {
        if self.require_ready().is_ok() {
            let _ = self.maybe_flush_manifest_at(now_ms);
        }
    }

    // ─── Durable Upload Queue, SHA-256 dedup, & live-edit save-back (ADR-0002/0003/0005) ─────

    /// Persists a new upload job into the durable SQLite Upload Queue (works offline and online).
    pub fn enqueue_upload(&self, req: EnqueueUpload) -> RemoteResult<UploadJob> {
        self.enqueue_upload_at(req, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::enqueue_upload`] for testing.
    pub fn enqueue_upload_at(&self, req: EnqueueUpload, now_ms: i64) -> RemoteResult<UploadJob> {
        let canonical = normalize_non_root_path(&req.target_drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        self.with_store(|store| Ok(store.upload_queue().enqueue(req, now_ms)?))
    }

    /// Enqueues a live-edit save-back for an opened file in the Content Cache (ADR-0005).
    pub fn enqueue_live_edit(
        &self,
        local_source_path: impl Into<PathBuf>,
        target_drive_path: impl Into<String>,
    ) -> RemoteResult<UploadJob> {
        self.enqueue_upload(EnqueueUpload {
            local_source_path: local_source_path.into(),
            target_drive_path: target_drive_path.into(),
            collision_policy: CollisionPolicy::Replace,
            is_live_edit: true,
        })
    }

    /// Lists jobs in the durable SQLite Upload Queue.
    pub fn list_upload_queue(&self, include_done: bool) -> RemoteResult<Vec<UploadJob>> {
        self.with_store(|store| Ok(store.upload_queue().list(include_done)?))
    }

    /// Cancels and removes a queued upload job from SQLite so it will not be retried.
    pub fn cancel_upload_job(&self, job_id: i64) -> RemoteResult<bool> {
        self.with_store(|store| Ok(store.upload_queue().cancel(job_id)?))
    }

    /// Resets failed `Upload Queue` jobs (optionally filtered to `path_filter`) so they retry
    /// immediately on the next background sync tick.
    pub fn retry_failed_uploads(&self, path_filter: Option<&str>) -> RemoteResult<usize> {
        let now_ms = now_epoch_ms();
        self.with_store(|store| Ok(store.upload_queue().retry_failed_now(path_filter, now_ms)?))
    }

    /// Processes a single eligible job from the durable Upload Queue.
    pub fn process_upload_queue_once(&self) -> RemoteResult<QueueStepOutcome> {
        self.process_upload_queue_once_at(now_epoch_ms())
    }

    /// Processes a specific queued upload `job_id` immediately with real-time byte progress
    /// updates and cooperative cancellation via `observer`.
    pub fn process_upload_job_with_progress(
        &self,
        job_id: i64,
        observer: Option<&dyn UploadProgressObserver>,
    ) -> RemoteResult<QueueStepOutcome> {
        let now_ms = now_epoch_ms();
        if !self.is_online() {
            return Ok(QueueStepOutcome::Offline);
        }
        if observer.is_some_and(UploadProgressObserver::is_cancelled) {
            let _ = self.cancel_upload_job(job_id);
            return Err(RemoteError::Cancelled);
        }
        if let Some(proxy) = self.remote_proxy() {
            return proxy.process_upload_job(job_id, observer);
        }
        let Some(job) =
            self.with_store(|store| Ok(store.upload_queue().claim_job(job_id, now_ms)?))?
        else {
            return Ok(QueueStepOutcome::Empty);
        };
        // Foreground batch uploads flush the Manifest once after the batch finishes rather than
        // blocking every file on `pinChatMessage`.
        self.run_claimed_upload_job(job, now_ms, observer, false)
    }

    /// Deterministic timestamp variant of [`Self::process_upload_queue_once`] for testing.
    pub fn process_upload_queue_once_at(&self, now_ms: i64) -> RemoteResult<QueueStepOutcome> {
        if !self.is_online() {
            return Ok(QueueStepOutcome::Offline);
        }
        if let Some(proxy) = self.remote_proxy() {
            return proxy.process_upload_queue_once_at(now_ms);
        }

        let Some(job) =
            self.with_store(|store| Ok(store.upload_queue().claim_next_ready(now_ms)?))?
        else {
            return Ok(QueueStepOutcome::Empty);
        };

        self.run_claimed_upload_job(job, now_ms, None, true)
    }

    fn run_claimed_upload_job(
        &self,
        job: UploadJob,
        now_ms: i64,
        observer: Option<&dyn UploadProgressObserver>,
        flush_manifest: bool,
    ) -> RemoteResult<QueueStepOutcome> {
        let Ok(meta) = fs::metadata(&job.local_source_path) else {
            let msg = format!(
                "local source file missing: {}",
                job.local_source_path.display()
            );
            self.with_store(|store| {
                store
                    .upload_queue()
                    .mark_missing_source(job.id, &msg, now_ms)?;
                Ok(())
            })?;
            return Ok(QueueStepOutcome::Empty);
        };
        let file_size = meta.len();

        if let Err(TdError::FileTooLarge {
            size,
            limit,
            is_premium,
        }) = validate_file_size(file_size, self.is_premium())
        {
            self.with_store(|store| {
                let _ = store.upload_queue().cancel(job.id)?;
                Ok(())
            })?;
            self.cleanup_if_staged(&job.local_source_path);
            return Ok(QueueStepOutcome::RejectedTooLarge {
                job_id: job.id,
                size,
                limit,
                is_premium,
            });
        }

        let resolved_path = self.with_store(|store| {
            Ok(store
                .metadata()
                .resolve_collision_path(&job.target_drive_path, job.collision_policy)?)
        })?;
        let Some(resolved_path) = resolved_path else {
            self.with_store(|store| {
                store.upload_queue().mark_done(job.id, now_ms)?;
                Ok(())
            })?;
            self.cleanup_if_staged(&job.local_source_path);
            return Ok(QueueStepOutcome::Skipped {
                job_id: job.id,
                target_path: job.target_drive_path,
            });
        };

        let mtime_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(now_ms);

        self.finish_claimed_upload_job(
            &job,
            &resolved_path,
            file_size,
            mtime_ms,
            now_ms,
            observer,
            flush_manifest,
        )
    }

    fn finish_claimed_upload_job(
        &self,
        job: &UploadJob,
        resolved_path: &str,
        file_size: u64,
        mtime_ms: i64,
        now_ms: i64,
        observer: Option<&dyn UploadProgressObserver>,
        flush_manifest: bool,
    ) -> RemoteResult<QueueStepOutcome> {
        match self.execute_dedup_or_upload(
            &job.local_source_path,
            resolved_path,
            file_size,
            mtime_ms,
            job.is_live_edit,
            now_ms,
            observer,
        ) {
            Ok(outcome) => {
                self.with_store(|store| {
                    store.upload_queue().mark_done(job.id, now_ms)?;
                    Ok(())
                })?;
                self.cleanup_if_staged(&job.local_source_path);
                if flush_manifest {
                    let _ = self.maybe_flush_manifest_at(now_ms);
                }
                Ok(QueueStepOutcome::Uploaded {
                    job_id: job.id,
                    outcome,
                })
            }
            Err(UploadFailure::Cancelled) => {
                let _ = self.with_store(|store| {
                    let _ = store.upload_queue().cancel(job.id)?;
                    Ok(())
                });
                self.cleanup_if_staged(&job.local_source_path);
                Err(RemoteError::Cancelled)
            }
            Err(UploadFailure::Retryable(td_err)) => {
                let backoff_ms = retry_backoff_ms(&td_err, job.retry_count);
                let err_text = td_err.to_string();
                self.with_store(|store| {
                    let _ = store
                        .upload_queue()
                        .mark_retryable_failure(job.id, &err_text, backoff_ms, now_ms)?;
                    Ok(())
                })?;
                Ok(QueueStepOutcome::DeferredRetry {
                    job_id: job.id,
                    retry_after_ms: backoff_ms,
                    error: err_text,
                })
            }
            Err(UploadFailure::Fatal(err)) => {
                let err_text = err.to_string();
                let _ = self.with_store(|store| {
                    let _ = store.upload_queue().mark_retryable_failure(
                        job.id,
                        &err_text,
                        MAX_RETRY_BACKOFF_MS,
                        now_ms,
                    )?;
                    Ok(())
                });
                Err(err)
            }
        }
    }

    /// Streams `len` bytes from `reader` and uploads them to `drive_path` (adapter for
    /// [`crate::Remotes::upload_file`]).
    ///
    /// - Enforces Telegram's native 2 GB / 4 GB limit upfront (ADR-0003).
    /// - When online, deduplicates by SHA-256 or uploads immediately as a lossless Telegram
    ///   document with Caption Metadata.
    /// - When offline, persists the staged payload into the durable SQLite Upload Queue so it
    ///   uploads automatically on reconnect (ADR-0002).
    pub fn upload_stream(
        &self,
        drive_path: &str,
        reader: &mut dyn Read,
        len: u64,
        sink: &dyn TransferSink,
    ) -> RemoteResult<()> {
        if sink.cancelled() {
            return Err(RemoteError::Cancelled);
        }
        let canonical = normalize_non_root_path(drive_path)?;
        reject_virtual_trash_path(&canonical)?;
        validate_file_size(len, self.is_premium())?;

        let staging_path = self.next_staging_path("bin");
        if let Some(parent) = staging_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let written = match stream_to_file(reader, &staging_path, sink) {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = fs::remove_file(&staging_path);
                return Err(err);
            }
        };

        if let Err(err) = validate_file_size(written, self.is_premium()) {
            let _ = fs::remove_file(&staging_path);
            return Err(err.into());
        }

        let now_ms = now_epoch_ms();
        if let Some(proxy) = self.remote_proxy() {
            let job = self.enqueue_upload_at(
                EnqueueUpload {
                    local_source_path: staging_path.clone(),
                    target_drive_path: canonical,
                    collision_policy: CollisionPolicy::Replace,
                    is_live_edit: false,
                },
                now_ms,
            )?;
            if !self.is_online() {
                return Ok(());
            }
            let step = proxy.process_upload_job(job.id, None);
            return match step {
                Ok(
                    QueueStepOutcome::Empty
                    | QueueStepOutcome::Skipped { .. }
                    | QueueStepOutcome::Uploaded { .. },
                ) => {
                    let _ = fs::remove_file(&staging_path);
                    let _ = self.maybe_flush_manifest_at(now_ms);
                    Ok(())
                }
                Ok(QueueStepOutcome::Offline | QueueStepOutcome::DeferredRetry { .. }) => Ok(()),
                Ok(QueueStepOutcome::RejectedTooLarge { size, limit, .. }) => {
                    let _ = fs::remove_file(&staging_path);
                    Err(RemoteError::Server(format!(
                        "file size {size} exceeds Telegram limit {limit}"
                    )))
                }
                Err(err) => {
                    let _ = fs::remove_file(&staging_path);
                    Err(err)
                }
            };
        }
        if !self.is_online() {
            let _ = self.enqueue_upload_at(
                EnqueueUpload {
                    local_source_path: staging_path,
                    target_drive_path: canonical,
                    collision_policy: CollisionPolicy::Replace,
                    is_live_edit: false,
                },
                now_ms,
            )?;
            return Ok(());
        }

        let result = self.execute_dedup_or_upload(
            &staging_path,
            &canonical,
            written,
            now_ms,
            false,
            now_ms,
            None,
        );
        let _ = fs::remove_file(&staging_path);
        match result {
            Ok(_) => {
                let _ = self.maybe_flush_manifest_at(now_ms);
                Ok(())
            }
            Err(UploadFailure::Cancelled) => Err(RemoteError::Cancelled),
            Err(UploadFailure::Retryable(td_err)) => Err(td_err.into()),
            Err(UploadFailure::Fatal(err)) => Err(err),
        }
    }

    // ─── Internal transfer helpers ────────────────────────────────────────────────────────────

    fn require_file_node(&self, canonical: &str) -> RemoteResult<DriveNode> {
        let node = self.with_store(|store| {
            store
                .metadata()
                .stat(canonical)?
                .ok_or(RemoteError::NotFound)
        })?;
        if node.is_folder {
            return Err(RemoteError::Server(format!("not a file: {canonical}")));
        }
        Ok(node)
    }

    fn ensure_file_cached(&self, node: &DriveNode, now_ms: i64) -> RemoteResult<PathBuf> {
        let msg_id = node.telegram_message_id.ok_or_else(|| {
            RemoteError::Server(format!(
                "file '{}' has no Telegram message reference",
                node.path
            ))
        })?;
        let cache_key = cache_key_for_node(node).unwrap_or_else(|| format!("msg:{msg_id}"));

        // 1. Offline-capable Content Cache lookup.
        if let Some(hit) = self.with_store(|store| {
            Ok(store
                .content_cache()
                .get(&cache_key, CacheEntryKind::File, now_ms)?)
        })? {
            return Ok(hit);
        }

        // Zero-byte files (e.g. Explorer "New file") live purely in the Manifest without a
        // Telegram document attachment because Telegram rejects 0-byte document uploads.
        if node.size == 0 || msg_id == 0 {
            let ext = (!node.extension.is_empty()).then_some(node.extension.as_str());
            let put = self.with_store(|store| {
                Ok(store.content_cache().put_bytes(
                    &cache_key,
                    CacheEntryKind::File,
                    ext,
                    &[],
                    now_ms,
                )?)
            })?;
            return Ok(put.path);
        }

        // 2. Cache miss requires an active connection to Telegram.
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.fetch_to_cache(&node.path, u64::MAX);
        }
        let client = self.local_client()?;
        let channel = self.ensure_drive_channel()?;

        let msg = match client.get_message(channel.chat_id, msg_id) {
            Ok(msg) => msg,
            Err(err) if is_deleted_message_error(&err) => {
                return Err(RemoteError::Server(format!(
                    "File '{}' was deleted in Telegram outside ARC Drive (message {msg_id}); clean up the broken Manifest entry to reconcile",
                    node.path
                )));
            }
            Err(err) => return Err(err.into()),
        };

        let Some(doc) = msg.document() else {
            return Err(RemoteError::Server(format!(
                "File '{}' was deleted or replaced in Telegram outside ARC Drive (message {msg_id})",
                node.path
            )));
        };

        let local_downloaded = if doc.file.local.is_downloading_completed
            && let Some(path) = &doc.file.local.path
            && path.is_file()
        {
            path.clone()
        } else {
            let td_file = client.download_file(DownloadOptions::full_sync(doc.file.id))?;
            td_file.local.path.ok_or_else(|| {
                RemoteError::Server(format!(
                    "TDLib downloadFile did not return a local path for '{}'",
                    node.path
                ))
            })?
        };

        let ext = (!node.extension.is_empty()).then_some(node.extension.as_str());
        let put = self.with_store(|store| {
            Ok(store.content_cache().put_file(
                &cache_key,
                CacheEntryKind::File,
                ext,
                &local_downloaded,
                now_ms,
            )?)
        })?;
        Ok(put.path)
    }

    fn execute_dedup_or_upload(
        &self,
        local_source_path: &Path,
        resolved_drive_path: &str,
        file_size: u64,
        mtime_ms: i64,
        is_live_edit: bool,
        now_ms: i64,
        observer: Option<&dyn UploadProgressObserver>,
    ) -> Result<UploadOutcome, UploadFailure> {
        if observer.is_some_and(UploadProgressObserver::is_cancelled) {
            return Err(UploadFailure::Cancelled);
        }
        let sha256 = hash_file(local_source_path)
            .map_err(|err| UploadFailure::Fatal(RemoteError::from(err)))?;
        if observer.is_some_and(UploadProgressObserver::is_cancelled) {
            return Err(UploadFailure::Cancelled);
        }

        // 1. Check SHA-256 dedup across active + Trash entries (ADR-0005).
        let dedup_hit = self
            .with_store(|store| Ok(store.metadata().find_dedup_target(&sha256)?))
            .map_err(UploadFailure::Fatal)?;

        let (message_id, telegram_file_id, deduplicated) = if file_size == 0 {
            // Telegram rejects 0-byte `inputMessageDocument` uploads; track empty files directly
            // in the Manifest until non-empty content is saved via live-edit or replacement.
            if let Some(obs) = observer {
                obs.on_progress(0, 0);
            }
            (0, "empty".to_owned(), false)
        } else if let Some(hit) = dedup_hit {
            if let Some(obs) = observer {
                obs.on_progress(file_size, file_size);
            }
            (hit.telegram_message_id, hit.telegram_file_id, true)
        } else {
            let channel = self.ensure_drive_channel().map_err(UploadFailure::Fatal)?;
            let caption = encode_caption(&CaptionMetadata {
                path: resolved_drive_path.to_owned(),
                size: Some(file_size),
                modified_at: Some(mtime_ms),
                sha256: Some(sha256.clone()),
                mime_type: None,
            })
            .map_err(|err| UploadFailure::Fatal(RemoteError::from(err)))?;

            let req =
                UploadDocumentRequest::new(channel.chat_id, local_source_path, file_size, caption);
            let client = self.local_client().map_err(UploadFailure::Fatal)?;
            let sent =
                client
                    .send_document_with_progress(&req, observer)
                    .map_err(|err| match err {
                        TdError::Cancelled => UploadFailure::Cancelled,
                        err if err.is_retryable() => UploadFailure::Retryable(err),
                        err => UploadFailure::Fatal(err.into()),
                    })?;
            let remote_id = sent
                .document()
                .map_or_else(|| format!("msg_{}", sent.id), document_file_id);
            (sent.id, remote_id, false)
        };

        let file_ref = FileReference::new(
            resolved_drive_path,
            file_size,
            mtime_ms,
            Some(sha256.clone()),
            message_id,
            telegram_file_id.clone(),
            None,
        )
        .map_err(|err| UploadFailure::Fatal(RemoteError::from(err)))?;

        let ext = (!file_ref.extension.is_empty()).then(|| file_ref.extension.clone());

        let orphaned_msg_id = self
            .with_store(|store| {
                let orphaned = if is_live_edit {
                    store.metadata().replace_file_live_edit(
                        resolved_drive_path,
                        file_ref,
                        now_ms,
                    )?
                } else {
                    store.metadata().upsert_file(file_ref, now_ms)?
                };
                // Best-effort cache warm so newly uploaded files are readable offline immediately.
                let _ = store.content_cache().put_file(
                    &sha256,
                    CacheEntryKind::File,
                    ext.as_deref(),
                    local_source_path,
                    now_ms,
                );
                Ok(orphaned)
            })
            .map_err(UploadFailure::Fatal)?;

        if let Some(old_id) = orphaned_msg_id {
            let channel = self.ensure_drive_channel().map_err(UploadFailure::Fatal)?;
            self.delete_unreferenced_messages(channel.chat_id, &[old_id])
                .map_err(UploadFailure::Fatal)?;
        }

        Ok(UploadOutcome {
            path: resolved_drive_path.to_owned(),
            size: file_size,
            sha256,
            message_id,
            telegram_file_id,
            deduplicated,
            deleted_superseded_message_id: orphaned_msg_id,
        })
    }

    fn delete_unreferenced_messages(&self, chat_id: i64, message_ids: &[i64]) -> RemoteResult<()> {
        let real_ids: Vec<i64> = message_ids.iter().copied().filter(|&id| id > 0).collect();
        if real_ids.is_empty() {
            return Ok(());
        }
        let client = self.local_client()?;
        self.retry_flood_wait(|| client.delete_messages(chat_id, &real_ids, true))
    }

    fn cleanup_if_staged(&self, path: &Path) {
        let staging_dir = self.config.account_dir.join("staging");
        if path.starts_with(&staging_dir) {
            let _ = fs::remove_file(path);
        }
    }
}

enum UploadFailure {
    Cancelled,
    Retryable(TdError),
    Fatal(RemoteError),
}

fn stream_to_file(
    reader: &mut dyn Read,
    dest: &Path,
    sink: &dyn TransferSink,
) -> RemoteResult<u64> {
    let mut out = File::create(dest)?;
    let mut buf = vec![0u8; IO_CHUNK];
    let mut total = 0u64;
    loop {
        if sink.cancelled() {
            return Err(RemoteError::Cancelled);
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            out.flush()?;
            return Ok(total);
        }
        out.write_all(&buf[..n])?;
        total = total.saturating_add(n as u64);
        sink.add_bytes(n as u64);
    }
}

fn are_descendant_files_cached_readonly(
    cache: &crate::tg_store::ContentCache,
    descendants: &[DriveNode],
) -> crate::tg_store::StoreResult<bool> {
    let mut non_empty_files = descendants
        .iter()
        .filter(|n| !n.is_folder && n.size > 0)
        .peekable();
    if non_empty_files.peek().is_none() {
        return Ok(true);
    }
    let cached_map = cache.cached_rel_paths_readonly(CacheEntryKind::File)?;
    let cache_dir = cache.cache_dir();
    for node in non_empty_files {
        let Some(key) = cache_key_for_node(node) else {
            return Ok(false);
        };
        let Some(rel) = cached_map.get(&key) else {
            return Ok(false);
        };
        if !cache_dir.join(rel).is_file() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_node_cached_readonly(cache: &crate::tg_store::ContentCache, node: &DriveNode) -> bool {
    if node.size == 0 {
        return true;
    }
    let Some(key) = cache_key_for_node(node) else {
        return false;
    };
    cache
        .is_cached_readonly(&key, CacheEntryKind::File)
        .unwrap_or(false)
}

fn reject_virtual_trash_path(canonical: &str) -> RemoteResult<()> {
    if canonical == TRASH_PATH || canonical.starts_with("/.trash/") {
        return Err(RemoteError::Server(format!(
            "cannot directly mutate virtual Trash path '{canonical}'; use Trash operations"
        )));
    }
    Ok(())
}

fn is_previewable_image(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "tif" | "tiff"
    )
}

fn leaf_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_deleted_message_error(err: &TdError) -> bool {
    match err {
        TdError::Api { code: 404, .. } => true,
        TdError::Api { message, .. } => {
            let upper = message.to_ascii_uppercase();
            upper.contains("MESSAGE_NOT_FOUND")
                || upper.contains("MESSAGE NOT FOUND")
                || upper.contains("MESSAGE_ID_INVALID")
        }
        _ => false,
    }
}

fn retry_backoff_ms(err: &TdError, retry_count: u32) -> u64 {
    if let Some(secs) = err.flood_wait_secs() {
        return secs.max(1).saturating_mul(1_000);
    }
    let exp = retry_count.min(10);
    BASE_RETRY_BACKOFF_MS
        .saturating_mul(1u64 << exp)
        .min(MAX_RETRY_BACKOFF_MS)
}
