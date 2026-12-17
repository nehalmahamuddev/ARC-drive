//! Per-account SQLite Metadata Cache, FTS5 search index, virtual Trash, SHA-256 deduplication
//! lookup, and active+Trash reference counting (ADR-0001, ADR-0002, ADR-0005).

use std::collections::BTreeSet;
use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, params_from_iter};

use super::dedup::DedupMatch;
use super::error::{StoreError, StoreResult};
use super::manifest::{
    CommitThrottleConfig, DirtyState, ENTRY_FORMAT_VERSION_V1, FileReference, FolderEntry,
    MANIFEST_SCHEMA_VERSION, Manifest, Tombstone, TrashEntry,
};
use super::path::{
    ROOT_PATH, ancestor_folders, extension_of, join_path, normalize_non_root_path, normalize_path,
    split_parent_and_name, split_stem_and_ext,
};
use super::queue::CollisionPolicy;
use super::schema::{with_conn, with_tx};

/// Default maximum number of results returned by [`MetadataStore::search`].
pub const DEFAULT_SEARCH_LIMIT: usize = 200;

/// An active folder or File Reference stored in the local SQLite Metadata Cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveNode {
    /// Canonical Drive path (e.g. `"/Docs"` or `"/Docs/report.pdf"`).
    pub path: String,
    /// Canonical parent folder path (e.g. `"/"` or `"/Docs"`).
    pub parent_path: String,
    /// Entry display name.
    pub name: String,
    /// True if this node is a folder; false if it is a File Reference.
    pub is_folder: bool,
    /// Size in bytes (0 for folders).
    pub size: u64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub modified_at: i64,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at: i64,
    /// Lowercase hex SHA-256 hash for files, if known.
    pub sha256: Option<String>,
    /// Telegram message ID in the Drive Channel for files.
    pub telegram_message_id: Option<i64>,
    /// Telegram remote file identifier for files.
    pub telegram_file_id: Option<String>,
    /// Optional MIME type for files.
    pub mime_type: Option<String>,
    /// Lowercase extension without leading dot (`""` for folders or extensionless files).
    pub extension: String,
    /// Storage entry format version (`1` for plain unchunked documents per ADR-0003).
    pub entry_version: u32,
}

impl DriveNode {
    /// Converts a file node into a [`FileReference`], returning `None` for folders.
    pub fn to_file_reference(&self) -> Option<FileReference> {
        if self.is_folder {
            return None;
        }
        Some(FileReference {
            path: self.path.clone(),
            name: self.name.clone(),
            size: self.size,
            modified_at: self.modified_at,
            sha256: self.sha256.clone(),
            telegram_message_id: self.telegram_message_id?,
            telegram_file_id: self.telegram_file_id.clone()?,
            mime_type: self.mime_type.clone(),
            extension: self.extension.clone(),
            entry_version: self.entry_version,
        })
    }
}

/// Offline metadata search query executed against SQLite FTS5 and indexed node columns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchQuery {
    /// Free-text query matched via FTS5 across filename, path, extension, size, and date.
    pub text: Option<String>,
    /// Exact extension filter (case-insensitive, with or without leading `.`).
    pub extension: Option<String>,
    /// Minimum file size in bytes (inclusive).
    pub min_size: Option<u64>,
    /// Maximum file size in bytes (inclusive).
    pub max_size: Option<u64>,
    /// Minimum `modified_at` Unix epoch ms (inclusive).
    pub modified_after: Option<i64>,
    /// Maximum `modified_at` Unix epoch ms (inclusive).
    pub modified_before: Option<i64>,
    /// Restrict results to descendants under this canonical Drive folder prefix.
    pub path_prefix: Option<String>,
    /// Whether folders may appear in results (defaults to `true`).
    pub include_folders: bool,
    /// Maximum number of results to return.
    pub limit: usize,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            text: None,
            extension: None,
            min_size: None,
            max_size: None,
            modified_after: None,
            modified_before: None,
            path_prefix: None,
            include_folders: true,
            limit: DEFAULT_SEARCH_LIMIT,
        }
    }
}

impl SearchQuery {
    /// Convenience constructor for a free-text search query.
    pub fn text(query: impl Into<String>) -> Self {
        Self {
            text: Some(query.into()),
            ..Self::default()
        }
    }
}

/// Outcome of purging expired virtual Trash entries older than the retention window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashPurgeSummary {
    /// Number of expired `Trash` rows removed from the `Metadata Cache` / `Manifest`.
    pub purged_entries: usize,
    /// Sorted, deduplicated `telegram_message_id`s whose active+Trash `File Reference` count
    /// reached zero and are safe to delete from the `Drive Channel`.
    pub unreferenced_message_ids: Vec<i64>,
}

/// Handle to the SQLite Metadata Cache, FTS5 search index, virtual Trash, and dedup/ref-count
/// engine backed by a shared per-account connection.
#[derive(Clone)]
pub struct MetadataStore {
    conn: Arc<Mutex<Connection>>,
    throttle: CommitThrottleConfig,
}

/// Summary of stored bytes and item counts across the three ARC Drive buckets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArcDriveStorageStats {
    /// Total bytes across all active files in ARC Drive.
    pub drive_bytes: u64,
    /// Total count of active files in ARC Drive.
    pub drive_files: u64,
    /// Total bytes of files in the virtual `/Inbox` folder.
    pub inbox_bytes: u64,
    /// Total count of files in the virtual `/Inbox` folder.
    pub inbox_files: u64,
    /// Total bytes of soft-deleted files in virtual Trash.
    pub trash_bytes: u64,
    /// Total count of soft-deleted files in virtual Trash.
    pub trash_items: u64,
}

impl MetadataStore {
    pub(crate) fn new(conn: Arc<Mutex<Connection>>, throttle: CommitThrottleConfig) -> Self {
        Self { conn, throttle }
    }

    /// Returns the configured Manifest commit throttle policy.
    pub const fn throttle_config(&self) -> CommitThrottleConfig {
        self.throttle
    }

    /// Replaces the local Metadata Cache, FTS5 search index, and virtual Trash from a downloaded
    /// or recovered [`Manifest`] (used on new device login, sync merge, or Caption recovery).
    pub fn hydrate_from_manifest(
        &self,
        manifest: &Manifest,
        manifest_message_id: Option<i64>,
    ) -> StoreResult<()> {
        let mut canonical = manifest.clone();
        canonical.canonicalize();

        with_tx(&self.conn, |tx| {
            tx.execute("DELETE FROM nodes_fts", [])?;
            tx.execute("DELETE FROM nodes", [])?;
            tx.execute("DELETE FROM trash_entries", [])?;
            tx.execute("DELETE FROM tombstones", [])?;

            for folder in &canonical.folders {
                let norm = normalize_non_root_path(&folder.path)?;
                ensure_ancestors_tx(tx, &norm, folder.created_at)?;
                insert_or_update_folder_tx(tx, &norm, folder.created_at, folder.modified_at)?;
            }

            for file in &canonical.files {
                let norm = normalize_non_root_path(&file.path)?;
                ensure_ancestors_tx(tx, &norm, file.modified_at)?;
                let mut normalized_file = file.clone();
                normalized_file.path = norm;
                let (_, name) = split_parent_and_name(&normalized_file.path)?;
                normalized_file.name = name;
                normalized_file.extension = extension_of(&normalized_file.name);
                if let Some(hash) = &mut normalized_file.sha256 {
                    *hash = hash.to_ascii_lowercase();
                }
                upsert_file_row_tx(tx, &normalized_file)?;
            }

            for entry in &canonical.trash {
                insert_trash_row_tx(tx, entry)?;
            }

            for tomb in &canonical.tombstones {
                let norm = normalize_non_root_path(&tomb.path)?;
                tx.execute(
                    "INSERT OR REPLACE INTO tombstones(path, deleted_at) VALUES (?1, ?2)",
                    params![norm, tomb.deleted_at],
                )?;
            }

            tx.execute(
                "UPDATE sync_meta
                 SET revision = ?1,
                     updated_at = ?2,
                     manifest_message_id = ?3,
                     dirty_ops = 0,
                     first_dirty_at = NULL,
                     last_committed_at = ?2
                 WHERE id = 1",
                params![
                    manifest.revision.cast_signed(),
                    manifest.updated_at,
                    manifest_message_id,
                ],
            )?;
            Ok(())
        })
    }

    /// Exports the current SQLite Metadata Cache, Trash, and tombstones as a [`Manifest`].
    pub fn export_manifest(&self, now_ms: i64) -> StoreResult<Manifest> {
        with_conn(&self.conn, |conn| export_manifest_conn(conn, now_ms, false))
    }

    /// Returns the current local dirty-tracking state from SQLite `sync_meta`.
    pub fn dirty_state(&self) -> StoreResult<DirtyState> {
        with_conn(&self.conn, read_dirty_state)
    }

    /// Returns true if batched/throttled Manifest commit should flush to Telegram now.
    pub fn should_flush_manifest(&self, now_ms: i64) -> StoreResult<bool> {
        let state = self.dirty_state()?;
        Ok(state.should_flush(self.throttle, now_ms))
    }

    /// Builds the next Manifest revision (`last_committed_revision + 1`) ready to be published
    /// to Telegram on throttled or explicit flush.
    pub fn prepare_manifest_commit(&self, now_ms: i64) -> StoreResult<Manifest> {
        with_conn(&self.conn, |conn| export_manifest_conn(conn, now_ms, true))
    }

    /// Records that `revision` was successfully committed/pinned to Telegram at
    /// `manifest_message_id`, clearing local dirty counters.
    pub fn mark_manifest_committed(
        &self,
        revision: u64,
        manifest_message_id: i64,
        committed_at: i64,
    ) -> StoreResult<()> {
        with_conn(&self.conn, |conn| {
            conn.execute(
                "UPDATE sync_meta
                 SET revision = ?1,
                     updated_at = ?2,
                     manifest_message_id = ?3,
                     dirty_ops = 0,
                     first_dirty_at = NULL,
                     last_committed_at = ?2
                 WHERE id = 1",
                params![revision.cast_signed(), committed_at, manifest_message_id],
            )?;
            Ok(())
        })
    }

    /// Lists direct children of `dir_path` instantaneously from the offline SQLite Metadata Cache.
    ///
    /// Folders are returned first, followed by files, ordered case-insensitively by name.
    pub fn list_dir(&self, dir_path: &str) -> StoreResult<Vec<DriveNode>> {
        let canonical = normalize_path(dir_path)?;
        with_conn(&self.conn, |conn| {
            let mut stmt = conn.prepare(
                "SELECT path, parent_path, name, is_folder, size, modified_at, created_at,
                        sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
                 FROM nodes
                 WHERE parent_path = ?1
                 ORDER BY is_folder DESC, name COLLATE NOCASE ASC, name ASC",
            )?;
            let rows = stmt.query_map([canonical], row_to_node)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Lists all active descendant files and folders strictly beneath `prefix_path` from the
    /// offline SQLite `Metadata Cache`, ordered shallowest-first (folders before files at equal depth).
    pub fn list_subtree(&self, prefix_path: &str) -> StoreResult<Vec<DriveNode>> {
        let canonical = normalize_path(prefix_path)?;
        let like_pattern = if canonical == ROOT_PATH {
            "/%".to_owned()
        } else {
            format!("{}/%", escape_like(&canonical))
        };
        with_conn(&self.conn, |conn| {
            let mut stmt = conn.prepare(
                "SELECT path, parent_path, name, is_folder, size, modified_at, created_at,
                        sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
                 FROM nodes
                 WHERE path LIKE ?1 ESCAPE '\\'
                 ORDER BY is_folder DESC, length(path) ASC, path ASC",
            )?;
            let rows = stmt.query_map([like_pattern], row_to_node)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Computes total stored bytes and item counts for ARC Drive, Inbox, and Trash.
    pub fn storage_stats(&self) -> StoreResult<ArcDriveStorageStats> {
        with_conn(&self.conn, |conn| {
            let (drive_bytes, drive_files): (i64, i64) = conn.query_row(
                "SELECT COALESCE(SUM(size), 0), COUNT(*) FROM nodes WHERE is_folder = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let (inbox_bytes, inbox_files): (i64, i64) = conn.query_row(
                "SELECT COALESCE(SUM(size), 0), COUNT(*) FROM nodes
                 WHERE is_folder = 0 AND (path = '/Inbox' OR path LIKE '/Inbox/%')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let (trash_bytes, trash_items): (i64, i64) = conn.query_row(
                "SELECT COALESCE(SUM(size), 0), COUNT(*) FROM trash_entries WHERE is_folder = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok(ArcDriveStorageStats {
                drive_bytes: u64::try_from(drive_bytes.max(0)).unwrap_or(0),
                drive_files: u64::try_from(drive_files.max(0)).unwrap_or(0),
                inbox_bytes: u64::try_from(inbox_bytes.max(0)).unwrap_or(0),
                inbox_files: u64::try_from(inbox_files.max(0)).unwrap_or(0),
                trash_bytes: u64::try_from(trash_bytes.max(0)).unwrap_or(0),
                trash_items: u64::try_from(trash_items.max(0)).unwrap_or(0),
            })
        })
    }

    /// Retrieves metadata for a single active node at `path` from the offline SQLite Metadata Cache.
    pub fn stat(&self, path: &str) -> StoreResult<Option<DriveNode>> {
        let canonical = normalize_path(path)?;
        if canonical == ROOT_PATH {
            let updated_at: i64 = with_conn(&self.conn, |conn| {
                Ok(
                    conn.query_row("SELECT updated_at FROM sync_meta WHERE id = 1", [], |row| {
                        row.get(0)
                    })?,
                )
            })?;
            return Ok(Some(DriveNode {
                path: ROOT_PATH.to_owned(),
                parent_path: ROOT_PATH.to_owned(),
                name: String::new(),
                is_folder: true,
                size: 0,
                modified_at: updated_at,
                created_at: 0,
                sha256: None,
                telegram_message_id: None,
                telegram_file_id: None,
                mime_type: None,
                extension: String::new(),
                entry_version: ENTRY_FORMAT_VERSION_V1,
            }));
        }

        with_conn(&self.conn, |conn| {
            let node = conn
                .query_row(
                    "SELECT path, parent_path, name, is_folder, size, modified_at, created_at,
                            sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
                     FROM nodes
                     WHERE path = ?1",
                    [canonical],
                    row_to_node,
                )
                .optional()?;
            Ok(node)
        })
    }

    /// Searches active files and folders offline using the SQLite FTS5 index plus structured
    /// metadata filters (extension, size range, modified date range, folder prefix).
    pub fn search(&self, query: &SearchQuery) -> StoreResult<Vec<DriveNode>> {
        let fts_expr = match query.text.as_deref().map(parse_fts_text_filter) {
            None | Some(FtsTextFilter::Empty) => None,
            Some(FtsTextFilter::Unmatchable) => return Ok(Vec::new()),
            Some(FtsTextFilter::Match(expr)) => Some(expr),
        };
        let ext_filter = query
            .extension
            .as_deref()
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty());
        let prefix_filter = match &query.path_prefix {
            Some(prefix) => {
                let norm = normalize_path(prefix)?;
                if norm == ROOT_PATH { None } else { Some(norm) }
            }
            None => None,
        };

        let mut sql = String::from(
            "SELECT n.path, n.parent_path, n.name, n.is_folder, n.size, n.modified_at, n.created_at,
                    n.sha256, n.telegram_message_id, n.telegram_file_id, n.mime_type, n.extension, n.entry_version
             FROM nodes n ",
        );
        let mut conditions: Vec<String> = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(expr) = fts_expr {
            sql.push_str("INNER JOIN nodes_fts f ON f.node_id = n.id ");
            conditions.push("nodes_fts MATCH ?".to_owned());
            values.push(rusqlite::types::Value::Text(expr));
        }
        if !query.include_folders {
            conditions.push("n.is_folder = 0".to_owned());
        }
        if let Some(ext) = ext_filter {
            conditions.push("n.extension = ?".to_owned());
            values.push(rusqlite::types::Value::Text(ext));
        }
        if let Some(min_size) = query.min_size {
            conditions.push("n.size >= ?".to_owned());
            values.push(rusqlite::types::Value::Integer(min_size.cast_signed()));
        }
        if let Some(max_size) = query.max_size {
            conditions.push("n.size <= ?".to_owned());
            values.push(rusqlite::types::Value::Integer(max_size.cast_signed()));
        }
        if let Some(after) = query.modified_after {
            conditions.push("n.modified_at >= ?".to_owned());
            values.push(rusqlite::types::Value::Integer(after));
        }
        if let Some(before) = query.modified_before {
            conditions.push("n.modified_at <= ?".to_owned());
            values.push(rusqlite::types::Value::Integer(before));
        }
        if let Some(prefix) = prefix_filter {
            conditions.push("(n.path = ? OR n.path LIKE ? ESCAPE '\\')".to_owned());
            let like = format!("{}/%", escape_like(&prefix));
            values.push(rusqlite::types::Value::Text(prefix));
            values.push(rusqlite::types::Value::Text(like));
        }

        if !conditions.is_empty() {
            sql.push_str("WHERE ");
            sql.push_str(&conditions.join(" AND "));
            sql.push(' ');
        }

        sql.push_str("ORDER BY n.is_folder DESC, n.modified_at DESC, n.path ASC LIMIT ?");
        let limit = i64::try_from(query.limit.clamp(1, 10_000)).unwrap_or(10_000);
        values.push(rusqlite::types::Value::Integer(limit));

        with_conn(&self.conn, |conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(values), row_to_node)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Creates a folder (and any missing ancestor folders) immediately in SQLite and marks the
    /// Manifest dirty.
    pub fn create_folder(&self, path: &str, now_ms: i64) -> StoreResult<DriveNode> {
        let canonical = normalize_non_root_path(path)?;
        with_tx(&self.conn, |tx| {
            if let Some(existing_is_folder) = tx
                .query_row(
                    "SELECT is_folder FROM nodes WHERE path = ?1",
                    [&canonical],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
            {
                if existing_is_folder == 0 {
                    return Err(StoreError::AlreadyExists(canonical));
                }
                return query_node_tx(tx, &canonical);
            }

            ensure_ancestors_tx(tx, &canonical, now_ms)?;
            insert_or_update_folder_tx(tx, &canonical, now_ms, now_ms)?;
            tx.execute("DELETE FROM tombstones WHERE path = ?1", [&canonical])?;
            mark_dirty_tx(tx, now_ms)?;
            query_node_tx(tx, &canonical)
        })
    }

    /// Inserts or replaces an active [`FileReference`] immediately in SQLite, updating FTS5 and
    /// dirty tracking.
    ///
    /// If an existing file at `file.path` was replaced and its previous `telegram_message_id` now
    /// has zero references across both active files and virtual Trash (ADR-0005), returns
    /// `Ok(Some(old_message_id))` so the caller can delete the superseded Telegram message.
    pub fn upsert_file(&self, file: FileReference, now_ms: i64) -> StoreResult<Option<i64>> {
        let canonical = normalize_non_root_path(&file.path)?;
        let mut normalized = file;
        normalized.path.clone_from(&canonical);
        let (_, name) = split_parent_and_name(&canonical)?;
        normalized.name = name;
        normalized.extension = extension_of(&normalized.name);
        if let Some(hash) = &mut normalized.sha256 {
            *hash = hash.to_ascii_lowercase();
        }

        with_tx(&self.conn, |tx| {
            let old_entry: Option<(i64, Option<i64>)> = tx
                .query_row(
                    "SELECT is_folder, telegram_message_id FROM nodes WHERE path = ?1",
                    [&canonical],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;

            if let Some((1, _)) = old_entry {
                return Err(StoreError::AlreadyExists(format!(
                    "cannot overwrite folder with file: {canonical}"
                )));
            }

            let previous_msg_id = old_entry.and_then(|(_, msg_id)| msg_id);

            ensure_ancestors_tx(tx, &canonical, now_ms)?;
            upsert_file_row_tx(tx, &normalized)?;
            tx.execute("DELETE FROM tombstones WHERE path = ?1", [&canonical])?;
            mark_dirty_tx(tx, now_ms)?;

            let orphaned = match previous_msg_id {
                Some(old_id) if old_id != normalized.telegram_message_id => {
                    if count_message_refs_tx(tx, old_id)? == 0 {
                        Some(old_id)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            Ok(orphaned)
        })
    }

    /// Replaces an active file after a live-edit save-back (ADR-0005) and returns the superseded
    /// Telegram message ID iff its reference count across active files and Trash reached zero.
    pub fn replace_file_live_edit(
        &self,
        path: &str,
        mut new_file: FileReference,
        now_ms: i64,
    ) -> StoreResult<Option<i64>> {
        let canonical = normalize_non_root_path(path)?;
        new_file.path = canonical;
        self.upsert_file(new_file, now_ms)
    }

    /// Updates a file node's local `size` and `modified_at` immediately in SQLite (and FTS5)
    /// while preserving its last-synced `sha256`, `telegram_message_id`, and `telegram_file_id`
    /// until the debounced upload completes.
    pub fn update_file_local_metadata(
        &self,
        path: &str,
        size: u64,
        modified_at: i64,
    ) -> StoreResult<DriveNode> {
        let canonical = normalize_non_root_path(path)?;
        with_tx(&self.conn, |tx| {
            let row: Option<(i64, i64, String, String)> = tx
                .query_row(
                    "SELECT id, is_folder, name, extension FROM nodes WHERE path = ?1",
                    [&canonical],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((id, is_folder, name, ext)) = row else {
                return Err(StoreError::NotFound(canonical));
            };
            if is_folder != 0 {
                return Err(StoreError::InvalidOperation(format!(
                    "cannot update file metadata on folder: {canonical}"
                )));
            }
            tx.execute(
                "UPDATE nodes SET size = ?1, modified_at = ?2 WHERE id = ?3",
                params![size.cast_signed(), modified_at, id],
            )?;
            sync_fts_row_tx(tx, id, &name, &canonical, &ext, size, modified_at)?;
            mark_dirty_tx(tx, modified_at)?;
            query_node_tx(tx, &canonical)
        })
    }

    /// Renames or moves a file or folder (including all nested descendants) immediately in SQLite
    /// and updates FTS5 and dirty tracking.
    pub fn rename_or_move(&self, from_path: &str, to_path: &str, now_ms: i64) -> StoreResult<()> {
        let from = normalize_non_root_path(from_path)?;
        let to = normalize_non_root_path(to_path)?;
        if from == to {
            return Ok(());
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(StoreError::InvalidOperation(format!(
                "cannot move folder '{from}' into its own descendant '{to}'"
            )));
        }

        with_tx(&self.conn, |tx| {
            let exists_from: Option<i64> = tx
                .query_row(
                    "SELECT is_folder FROM nodes WHERE path = ?1",
                    [&from],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(is_folder) = exists_from else {
                return Err(StoreError::NotFound(from));
            };

            let exists_to: Option<i64> = tx
                .query_row("SELECT id FROM nodes WHERE path = ?1", [&to], |r| r.get(0))
                .optional()?;
            if exists_to.is_some() {
                return Err(StoreError::AlreadyExists(to));
            }

            ensure_ancestors_tx(tx, &to, now_ms)?;
            let nodes_to_move = collect_subtree_nodes_tx(tx, &from, is_folder == 1)?;

            for (id, node) in nodes_to_move {
                let new_path = if node.path == from {
                    to.clone()
                } else {
                    let suffix = &node.path[from.len()..];
                    format!("{to}{suffix}")
                };
                let (new_parent, new_name) = split_parent_and_name(&new_path)?;
                let new_ext = if node.is_folder {
                    String::new()
                } else {
                    extension_of(&new_name)
                };
                let updated_modified_at = if node.is_folder && node.path == from {
                    now_ms
                } else {
                    node.modified_at
                };
                tx.execute(
                    "UPDATE nodes
                     SET path = ?1, parent_path = ?2, name = ?3, extension = ?4, modified_at = ?5
                     WHERE id = ?6",
                    params![
                        &new_path,
                        &new_parent,
                        &new_name,
                        &new_ext,
                        updated_modified_at,
                        id
                    ],
                )?;
                sync_fts_row_tx(
                    tx,
                    id,
                    &new_name,
                    &new_path,
                    &new_ext,
                    node.size,
                    updated_modified_at,
                )?;
                record_tombstone_tx(tx, &node.path, now_ms)?;
                tx.execute("DELETE FROM tombstones WHERE path = ?1", [&new_path])?;
            }

            mark_dirty_tx(tx, now_ms)?;
            Ok(())
        })
    }

    /// Soft-deletes an active file or folder subtree into the virtual Trash.
    ///
    /// Telegram message references remain counted while entries reside in Trash (ADR-0005).
    pub fn move_to_trash(&self, path: &str, now_ms: i64) -> StoreResult<Vec<TrashEntry>> {
        let canonical = normalize_non_root_path(path)?;
        with_tx(&self.conn, |tx| {
            let like_pattern = format!("{}/%", escape_like(&canonical));
            let targets: Vec<(i64, DriveNode)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, path, parent_path, name, is_folder, size, modified_at, created_at,
                            sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
                     FROM nodes
                     WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'
                     ORDER BY length(path) ASC",
                )?;
                let rows = stmt.query_map(params![&canonical, &like_pattern], |row| {
                    Ok((row.get::<_, i64>(0)?, row_to_node_offset(row, 1)?))
                })?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };

            if targets.is_empty() {
                return Err(StoreError::NotFound(canonical));
            }

            let mut created = Vec::with_capacity(targets.len());
            for (id, node) in targets {
                let seq = next_trash_seq_tx(tx)?;
                let trash_id = format!("trash:{now_ms}:{seq}");
                let entry = TrashEntry {
                    id: trash_id,
                    original_path: node.path.clone(),
                    deleted_at: now_ms,
                    is_folder: node.is_folder,
                    file: node.to_file_reference(),
                };
                insert_trash_row_tx(tx, &entry)?;
                tx.execute("DELETE FROM nodes_fts WHERE node_id = ?1", [id])?;
                tx.execute("DELETE FROM nodes WHERE id = ?1", [id])?;
                record_tombstone_tx(tx, &node.path, now_ms)?;
                created.push(entry);
            }

            mark_dirty_tx(tx, now_ms)?;
            Ok(created)
        })
    }

    /// Lists all entries currently in the virtual Trash, newest deletion first.
    pub fn list_trash(&self) -> StoreResult<Vec<TrashEntry>> {
        with_conn(&self.conn, |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, original_path, name, is_folder, deleted_at, size, modified_at,
                        sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
                 FROM trash_entries
                 ORDER BY deleted_at DESC, id ASC",
            )?;
            let rows = stmt.query_map([], row_to_trash)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Restores a virtual Trash entry back to its `original_path` (or `target_path_override`).
    pub fn restore_from_trash(
        &self,
        trash_id: &str,
        target_path_override: Option<&str>,
        now_ms: i64,
    ) -> StoreResult<DriveNode> {
        with_tx(&self.conn, |tx| {
            let entry: Option<TrashEntry> = tx
                .query_row(
                    "SELECT id, original_path, name, is_folder, deleted_at, size, modified_at,
                            sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
                     FROM trash_entries
                     WHERE id = ?1",
                    [trash_id],
                    row_to_trash,
                )
                .optional()?;
            let Some(entry) = entry else {
                return Err(StoreError::NotFound(trash_id.to_owned()));
            };

            let dest = match target_path_override {
                Some(override_path) => normalize_non_root_path(override_path)?,
                None => normalize_non_root_path(&entry.original_path)?,
            };

            let conflict: Option<i64> = tx
                .query_row("SELECT id FROM nodes WHERE path = ?1", [&dest], |r| {
                    r.get(0)
                })
                .optional()?;
            if conflict.is_some() {
                return Err(StoreError::AlreadyExists(dest));
            }

            ensure_ancestors_tx(tx, &dest, now_ms)?;
            if entry.is_folder {
                insert_or_update_folder_tx(tx, &dest, now_ms, now_ms)?;
            } else {
                let Some(mut file) = entry.file else {
                    return Err(StoreError::InvalidOperation(format!(
                        "trash file entry '{trash_id}' is missing file metadata"
                    )));
                };
                file.path.clone_from(&dest);
                let (_, name) = split_parent_and_name(&dest)?;
                file.name = name;
                file.extension = extension_of(&file.name);
                upsert_file_row_tx(tx, &file)?;
            }

            tx.execute("DELETE FROM trash_entries WHERE id = ?1", [trash_id])?;
            tx.execute("DELETE FROM tombstones WHERE path = ?1", [&dest])?;
            mark_dirty_tx(tx, now_ms)?;

            query_node_tx(tx, &dest)
        })
    }

    /// Permanently removes a single Trash entry and returns every `telegram_message_id` whose
    /// reference count across active files and Trash reached zero (ADR-0005).
    pub fn permanently_delete_trash_entry(
        &self,
        trash_id: &str,
        now_ms: i64,
    ) -> StoreResult<Vec<i64>> {
        with_tx(&self.conn, |tx| {
            let msg_id: Option<Option<i64>> = tx
                .query_row(
                    "SELECT telegram_message_id FROM trash_entries WHERE id = ?1",
                    [trash_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(candidate) = msg_id else {
                return Err(StoreError::NotFound(trash_id.to_owned()));
            };

            tx.execute("DELETE FROM trash_entries WHERE id = ?1", [trash_id])?;
            mark_dirty_tx(tx, now_ms)?;

            let mut to_delete = Vec::new();
            if let Some(id) = candidate
                && count_message_refs_tx(tx, id)? == 0
            {
                to_delete.push(id);
            }
            Ok(to_delete)
        })
    }

    /// Empties the entire virtual Trash and returns the exact sorted, deduplicated list of
    /// `telegram_message_id`s whose reference count across active files and Trash reached zero.
    pub fn empty_trash(&self, now_ms: i64) -> StoreResult<Vec<i64>> {
        with_tx(&self.conn, |tx| {
            let summary = purge_trash_rows_tx(tx, None, now_ms)?;
            Ok(summary.unreferenced_message_ids)
        })
    }

    /// Permanently removes virtual `Trash` entries with `deleted_at <= cutoff_ms`, records
    /// `last_trash_purge_at = now_ms`, and returns only `telegram_message_id`s whose active+Trash
    /// `File Reference` count reached zero (ADR-0005).
    pub fn purge_expired_trash(
        &self,
        cutoff_ms: i64,
        now_ms: i64,
    ) -> StoreResult<TrashPurgeSummary> {
        with_tx(&self.conn, |tx| {
            let summary = purge_trash_rows_tx(tx, Some(cutoff_ms), now_ms)?;
            tx.execute(
                "UPDATE sync_meta SET last_trash_purge_at = ?1 WHERE id = 1",
                [now_ms],
            )?;
            Ok(summary)
        })
    }

    /// Returns the Unix epoch ms of the most recent automated `Trash` retention sweep (`0` if never run).
    pub fn last_trash_purge_at(&self) -> StoreResult<i64> {
        with_conn(&self.conn, |conn| {
            Ok(conn.query_row(
                "SELECT last_trash_purge_at FROM sync_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )?)
        })
    }

    /// Permanently deletes an active file or folder subtree without sending it to Trash, returning
    /// the exact sorted, deduplicated list of `telegram_message_id`s whose reference count reached
    /// zero across both active files and Trash.
    pub fn permanently_delete_active(&self, path: &str, now_ms: i64) -> StoreResult<Vec<i64>> {
        let canonical = normalize_non_root_path(path)?;
        with_tx(&self.conn, |tx| {
            let like_pattern = format!("{}/%", escape_like(&canonical));
            let rows_info: Vec<(i64, String, Option<i64>)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, path, telegram_message_id
                     FROM nodes
                     WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'",
                )?;
                let rows = stmt.query_map(params![&canonical, &like_pattern], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };

            if rows_info.is_empty() {
                return Err(StoreError::NotFound(canonical));
            }

            let mut candidates = BTreeSet::new();
            for (id, node_path, msg_id) in rows_info {
                if let Some(m) = msg_id {
                    candidates.insert(m);
                }
                tx.execute("DELETE FROM nodes_fts WHERE node_id = ?1", [id])?;
                tx.execute("DELETE FROM nodes WHERE id = ?1", [id])?;
                record_tombstone_tx(tx, &node_path, now_ms)?;
            }

            mark_dirty_tx(tx, now_ms)?;

            let mut unreferenced = Vec::new();
            for msg_id in candidates {
                if count_message_refs_tx(tx, msg_id)? == 0 {
                    unreferenced.push(msg_id);
                }
            }
            Ok(unreferenced)
        })
    }

    /// Looks up an existing Drive Channel message matching `sha256` across active files (preferred)
    /// and Trash so uploads of identical content can skip network transfer (ADR-0005).
    pub fn find_dedup_target(&self, sha256: &str) -> StoreResult<Option<DedupMatch>> {
        let normalized = sha256.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Ok(None);
        }
        with_conn(&self.conn, |conn| {
            if let Some(hit) = conn
                .query_row(
                    "SELECT telegram_message_id, telegram_file_id, size
                     FROM nodes
                     WHERE sha256 = ?1 AND is_folder = 0 AND telegram_message_id IS NOT NULL
                           AND telegram_message_id > 0 AND telegram_file_id IS NOT NULL
                     ORDER BY id ASC
                     LIMIT 1",
                    [&normalized],
                    |row| {
                        Ok(DedupMatch {
                            telegram_message_id: row.get(0)?,
                            telegram_file_id: row.get(1)?,
                            size: row.get::<_, i64>(2)?.cast_unsigned(),
                            sha256: normalized.clone(),
                        })
                    },
                )
                .optional()?
            {
                return Ok(Some(hit));
            }

            let trash_hit = conn
                .query_row(
                    "SELECT telegram_message_id, telegram_file_id, size
                     FROM trash_entries
                     WHERE sha256 = ?1 AND is_folder = 0 AND telegram_message_id IS NOT NULL
                           AND telegram_message_id > 0 AND telegram_file_id IS NOT NULL
                     ORDER BY deleted_at DESC
                     LIMIT 1",
                    [&normalized],
                    |row| {
                        Ok(DedupMatch {
                            telegram_message_id: row.get(0)?,
                            telegram_file_id: row.get(1)?,
                            size: row.get::<_, i64>(2)?.cast_unsigned(),
                            sha256: normalized.clone(),
                        })
                    },
                )
                .optional()?;
            Ok(trash_hit)
        })
    }

    /// Returns the total reference count of `telegram_message_id` across both active files and
    /// virtual Trash (ADR-0005).
    pub fn message_ref_count(&self, telegram_message_id: i64) -> StoreResult<u64> {
        with_conn(&self.conn, |conn| {
            count_message_refs_conn(conn, telegram_message_id)
        })
    }

    /// Resolves a target Drive upload path according to [`CollisionPolicy`].
    ///
    /// - [`CollisionPolicy::Replace`]: always returns `Some(canonical_path)`.
    /// - [`CollisionPolicy::Skip`]: returns `None` if an active entry already exists at the path.
    /// - [`CollisionPolicy::KeepBoth`]: appends `" (2)"`, `" (3)"`, ... before the extension until
    ///   a free path is found.
    pub fn resolve_collision_path(
        &self,
        target_path: &str,
        policy: CollisionPolicy,
    ) -> StoreResult<Option<String>> {
        let canonical = normalize_non_root_path(target_path)?;
        if policy == CollisionPolicy::Replace {
            return Ok(Some(canonical));
        }
        with_conn(&self.conn, |conn| {
            let exists: bool = conn
                .query_row("SELECT 1 FROM nodes WHERE path = ?1", [&canonical], |_| {
                    Ok(())
                })
                .optional()?
                .is_some();

            if !exists {
                return Ok(Some(canonical));
            }

            match policy {
                CollisionPolicy::Replace => Ok(Some(canonical)),
                CollisionPolicy::Skip => Ok(None),
                CollisionPolicy::KeepBoth => {
                    let (parent, name) = split_parent_and_name(&canonical)?;
                    let (stem, dot_ext) = split_stem_and_ext(&name);
                    for n in 2u64.. {
                        let candidate_name = format!("{stem} ({n}){dot_ext}");
                        let candidate = join_path(&parent, &candidate_name)?;
                        let taken = conn
                            .query_row("SELECT 1 FROM nodes WHERE path = ?1", [&candidate], |_| {
                                Ok(())
                            })
                            .optional()?
                            .is_some();
                        if !taken {
                            return Ok(Some(candidate));
                        }
                    }
                    Ok(Some(canonical))
                }
            }
        })
    }
}

fn read_dirty_state(conn: &Connection) -> StoreResult<DirtyState> {
    let state = conn.query_row(
        "SELECT dirty_ops, first_dirty_at, revision, last_committed_at, manifest_message_id
         FROM sync_meta WHERE id = 1",
        [],
        |row| {
            Ok(DirtyState {
                dirty_ops: row.get::<_, i64>(0)?.cast_unsigned(),
                first_dirty_at: row.get(1)?,
                last_committed_revision: row.get::<_, i64>(2)?.cast_unsigned(),
                last_committed_at: row.get(3)?,
                manifest_message_id: row.get(4)?,
            })
        },
    )?;
    Ok(state)
}

fn mark_dirty_tx(tx: &Transaction<'_>, now_ms: i64) -> StoreResult<()> {
    tx.execute(
        "UPDATE sync_meta
         SET dirty_ops = dirty_ops + 1,
             first_dirty_at = COALESCE(first_dirty_at, ?1),
             updated_at = ?1
         WHERE id = 1",
        [now_ms],
    )?;
    Ok(())
}

fn next_trash_seq_tx(tx: &Transaction<'_>) -> StoreResult<u64> {
    tx.execute(
        "UPDATE sync_meta SET trash_seq = trash_seq + 1 WHERE id = 1",
        [],
    )?;
    let seq: i64 = tx.query_row("SELECT trash_seq FROM sync_meta WHERE id = 1", [], |r| {
        r.get(0)
    })?;
    Ok(seq.cast_unsigned())
}

fn record_tombstone_tx(tx: &Transaction<'_>, path: &str, deleted_at: i64) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO tombstones(path, deleted_at) VALUES (?1, ?2)
         ON CONFLICT(path) DO UPDATE SET deleted_at = MAX(deleted_at, excluded.deleted_at)",
        params![path, deleted_at],
    )?;
    Ok(())
}

fn ensure_ancestors_tx(tx: &Transaction<'_>, canonical_path: &str, ts: i64) -> StoreResult<()> {
    for ancestor in ancestor_folders(canonical_path)? {
        let exists: Option<i64> = tx
            .query_row(
                "SELECT is_folder FROM nodes WHERE path = ?1",
                [&ancestor],
                |r| r.get(0),
            )
            .optional()?;
        match exists {
            Some(1) => {}
            Some(_) => {
                return Err(StoreError::AlreadyExists(format!(
                    "ancestor path is a file, not a folder: {ancestor}"
                )));
            }
            None => {
                insert_or_update_folder_tx(tx, &ancestor, ts, ts)?;
            }
        }
    }
    Ok(())
}

fn insert_or_update_folder_tx(
    tx: &Transaction<'_>,
    canonical_path: &str,
    created_at: i64,
    modified_at: i64,
) -> StoreResult<i64> {
    let (parent_path, name) = split_parent_and_name(canonical_path)?;
    tx.execute(
        "INSERT INTO nodes(
            path, parent_path, name, is_folder, size, modified_at, created_at,
            sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
         ) VALUES (?1, ?2, ?3, 1, 0, ?4, ?5, NULL, NULL, NULL, NULL, '', ?6)
         ON CONFLICT(path) DO UPDATE SET
            modified_at = MAX(nodes.modified_at, excluded.modified_at),
            created_at = MIN(nodes.created_at, excluded.created_at)",
        params![
            canonical_path,
            parent_path,
            &name,
            modified_at,
            created_at,
            i64::from(ENTRY_FORMAT_VERSION_V1),
        ],
    )?;
    let node_id: i64 = tx.query_row(
        "SELECT id FROM nodes WHERE path = ?1",
        [canonical_path],
        |r| r.get(0),
    )?;
    sync_fts_row_tx(tx, node_id, &name, canonical_path, "", 0, modified_at)?;
    Ok(node_id)
}

fn upsert_file_row_tx(tx: &Transaction<'_>, file: &FileReference) -> StoreResult<i64> {
    let (parent_path, _) = split_parent_and_name(&file.path)?;
    tx.execute(
        "INSERT INTO nodes(
            path, parent_path, name, is_folder, size, modified_at, created_at,
            sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
         ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(path) DO UPDATE SET
            parent_path = excluded.parent_path,
            name = excluded.name,
            is_folder = 0,
            size = excluded.size,
            modified_at = excluded.modified_at,
            sha256 = excluded.sha256,
            telegram_message_id = excluded.telegram_message_id,
            telegram_file_id = excluded.telegram_file_id,
            mime_type = excluded.mime_type,
            extension = excluded.extension,
            entry_version = excluded.entry_version",
        params![
            &file.path,
            &parent_path,
            &file.name,
            file.size.cast_signed(),
            file.modified_at,
            &file.sha256,
            file.telegram_message_id,
            &file.telegram_file_id,
            &file.mime_type,
            &file.extension,
            i64::from(file.entry_version),
        ],
    )?;
    let node_id: i64 = tx.query_row("SELECT id FROM nodes WHERE path = ?1", [&file.path], |r| {
        r.get(0)
    })?;
    sync_fts_row_tx(
        tx,
        node_id,
        &file.name,
        &file.path,
        &file.extension,
        file.size,
        file.modified_at,
    )?;
    Ok(node_id)
}

fn insert_trash_row_tx(tx: &Transaction<'_>, entry: &TrashEntry) -> StoreResult<()> {
    let canonical = normalize_non_root_path(&entry.original_path)?;
    let (_, fallback_name) = split_parent_and_name(&canonical)?;
    if let Some(file) = &entry.file {
        tx.execute(
            "INSERT OR REPLACE INTO trash_entries(
                id, original_path, name, is_folder, deleted_at, size, modified_at,
                sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
             ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                &entry.id,
                &canonical,
                &file.name,
                entry.deleted_at,
                file.size.cast_signed(),
                file.modified_at,
                &file.sha256,
                file.telegram_message_id,
                &file.telegram_file_id,
                &file.mime_type,
                &file.extension,
                i64::from(file.entry_version),
            ],
        )?;
    } else {
        tx.execute(
            "INSERT OR REPLACE INTO trash_entries(
                id, original_path, name, is_folder, deleted_at, size, modified_at,
                sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
             ) VALUES (?1, ?2, ?3, 1, ?4, 0, ?4, NULL, NULL, NULL, NULL, '', ?5)",
            params![
                &entry.id,
                &canonical,
                &fallback_name,
                entry.deleted_at,
                i64::from(ENTRY_FORMAT_VERSION_V1),
            ],
        )?;
    }
    Ok(())
}

fn sync_fts_row_tx(
    tx: &Transaction<'_>,
    node_id: i64,
    name: &str,
    path: &str,
    extension: &str,
    size: u64,
    modified_at: i64,
) -> StoreResult<()> {
    tx.execute("DELETE FROM nodes_fts WHERE node_id = ?1", [node_id])?;
    let size_text = size.to_string();
    let date_text = format_date_utc(modified_at);
    tx.execute(
        "INSERT INTO nodes_fts(node_id, name, path, extension, size_text, modified_date)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![node_id, name, path, extension, size_text, date_text],
    )?;
    Ok(())
}

fn format_date_utc(epoch_ms: i64) -> String {
    jiff::Timestamp::from_millisecond(epoch_ms).map_or_else(
        |_| epoch_ms.to_string(),
        |ts| {
            let iso = ts.to_string();
            iso.split('T').next().unwrap_or(&iso).to_owned()
        },
    )
}

enum FtsTextFilter {
    Empty,
    Unmatchable,
    Match(String),
}

fn parse_fts_text_filter(raw: &str) -> FtsTextFilter {
    if raw.trim().is_empty() {
        return FtsTextFilter::Empty;
    }
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(|tok| format!("\"{tok}\"*"))
        .collect();
    if tokens.is_empty() {
        FtsTextFilter::Unmatchable
    } else {
        FtsTextFilter::Match(tokens.join(" AND "))
    }
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn purge_trash_rows_tx(
    tx: &Transaction<'_>,
    cutoff_ms: Option<i64>,
    now_ms: i64,
) -> StoreResult<TrashPurgeSummary> {
    let candidates: BTreeSet<i64> = match cutoff_ms {
        Some(cutoff) => {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT telegram_message_id
                 FROM trash_entries
                 WHERE deleted_at <= ?1 AND telegram_message_id IS NOT NULL",
            )?;
            let rows = stmt.query_map([cutoff], |r| r.get::<_, i64>(0))?;
            let mut set = BTreeSet::new();
            for r in rows {
                set.insert(r?);
            }
            set
        }
        None => {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT telegram_message_id
                 FROM trash_entries
                 WHERE telegram_message_id IS NOT NULL",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
            let mut set = BTreeSet::new();
            for r in rows {
                set.insert(r?);
            }
            set
        }
    };

    let purged_entries = match cutoff_ms {
        Some(cutoff) => tx.execute("DELETE FROM trash_entries WHERE deleted_at <= ?1", [cutoff])?,
        None => tx.execute("DELETE FROM trash_entries", [])?,
    };
    if purged_entries > 0 {
        mark_dirty_tx(tx, now_ms)?;
    }

    let mut unreferenced_message_ids = Vec::new();
    for msg_id in candidates {
        if count_message_refs_tx(tx, msg_id)? == 0 {
            unreferenced_message_ids.push(msg_id);
        }
    }
    Ok(TrashPurgeSummary {
        purged_entries,
        unreferenced_message_ids,
    })
}

fn count_message_refs_tx(tx: &Transaction<'_>, telegram_message_id: i64) -> StoreResult<u64> {
    count_message_refs_conn(tx, telegram_message_id)
}

fn count_message_refs_conn(conn: &Connection, telegram_message_id: i64) -> StoreResult<u64> {
    let active: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodes WHERE telegram_message_id = ?1",
        [telegram_message_id],
        |r| r.get(0),
    )?;
    let trashed: i64 = conn.query_row(
        "SELECT COUNT(*) FROM trash_entries WHERE telegram_message_id = ?1",
        [telegram_message_id],
        |r| r.get(0),
    )?;
    Ok((active + trashed).cast_unsigned())
}

fn collect_subtree_nodes_tx(
    tx: &Transaction<'_>,
    root_path: &str,
    include_descendants: bool,
) -> StoreResult<Vec<(i64, DriveNode)>> {
    let mut out = Vec::new();
    if include_descendants {
        let like_pattern = format!("{}/%", escape_like(root_path));
        let mut stmt = tx.prepare(
            "SELECT id, path, parent_path, name, is_folder, size, modified_at, created_at,
                    sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
             FROM nodes
             WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'
             ORDER BY length(path) ASC",
        )?;
        let rows = stmt.query_map(params![root_path, like_pattern], |row| {
            Ok((row.get::<_, i64>(0)?, row_to_node_offset(row, 1)?))
        })?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = tx.prepare(
            "SELECT id, path, parent_path, name, is_folder, size, modified_at, created_at,
                    sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
             FROM nodes
             WHERE path = ?1",
        )?;
        let rows = stmt.query_map([root_path], |row| {
            Ok((row.get::<_, i64>(0)?, row_to_node_offset(row, 1)?))
        })?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

fn query_node_tx(tx: &Transaction<'_>, canonical_path: &str) -> StoreResult<DriveNode> {
    let node = tx.query_row(
        "SELECT path, parent_path, name, is_folder, size, modified_at, created_at,
                sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
         FROM nodes
         WHERE path = ?1",
        [canonical_path],
        row_to_node,
    )?;
    Ok(node)
}

fn export_manifest_conn(
    conn: &Connection,
    now_ms: i64,
    bump_revision: bool,
) -> StoreResult<Manifest> {
    let state = read_dirty_state(conn)?;
    let revision = if bump_revision {
        state.last_committed_revision.saturating_add(1)
    } else {
        state.last_committed_revision
    };

    let mut folders = Vec::new();
    let mut files = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT path, parent_path, name, is_folder, size, modified_at, created_at,
                    sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
             FROM nodes
             ORDER BY path ASC",
        )?;
        let rows = stmt.query_map([], row_to_node)?;
        for row in rows {
            let node = row?;
            if node.is_folder {
                folders.push(FolderEntry {
                    path: node.path,
                    created_at: node.created_at,
                    modified_at: node.modified_at,
                });
            } else if let Some(file_ref) = node.to_file_reference() {
                files.push(file_ref);
            }
        }
    }

    let mut trash = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, original_path, name, is_folder, deleted_at, size, modified_at,
                    sha256, telegram_message_id, telegram_file_id, mime_type, extension, entry_version
             FROM trash_entries
             ORDER BY deleted_at DESC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_trash)?;
        for row in rows {
            trash.push(row?);
        }
    }

    let mut tombstones = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT path, deleted_at FROM tombstones ORDER BY path ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok(Tombstone {
                path: row.get(0)?,
                deleted_at: row.get(1)?,
            })
        })?;
        for row in rows {
            tombstones.push(row?);
        }
    }

    let mut manifest = Manifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        revision,
        updated_at: now_ms,
        folders,
        files,
        trash,
        tombstones,
    };
    manifest.canonicalize();
    Ok(manifest)
}

fn row_to_node(row: &Row<'_>) -> rusqlite::Result<DriveNode> {
    row_to_node_offset(row, 0)
}

fn row_to_node_offset(row: &Row<'_>, off: usize) -> rusqlite::Result<DriveNode> {
    let is_folder = row.get::<_, i64>(off + 3)? != 0;
    let size = row.get::<_, i64>(off + 4)?.cast_unsigned();
    let entry_version =
        u32::try_from(row.get::<_, i64>(off + 12)?).unwrap_or(ENTRY_FORMAT_VERSION_V1);
    Ok(DriveNode {
        path: row.get(off)?,
        parent_path: row.get(off + 1)?,
        name: row.get(off + 2)?,
        is_folder,
        size,
        modified_at: row.get(off + 5)?,
        created_at: row.get(off + 6)?,
        sha256: row.get(off + 7)?,
        telegram_message_id: row.get(off + 8)?,
        telegram_file_id: row.get(off + 9)?,
        mime_type: row.get(off + 10)?,
        extension: row.get(off + 11)?,
        entry_version,
    })
}

fn row_to_trash(row: &Row<'_>) -> rusqlite::Result<TrashEntry> {
    let id: String = row.get(0)?;
    let original_path: String = row.get(1)?;
    let name: String = row.get(2)?;
    let is_folder = row.get::<_, i64>(3)? != 0;
    let deleted_at: i64 = row.get(4)?;
    let file = if is_folder {
        None
    } else {
        let size = row.get::<_, i64>(5)?.cast_unsigned();
        let modified_at: i64 = row.get(6)?;
        let sha256: Option<String> = row.get(7)?;
        let telegram_message_id: Option<i64> = row.get(8)?;
        let telegram_file_id: Option<String> = row.get(9)?;
        let mime_type: Option<String> = row.get(10)?;
        let extension: String = row.get(11)?;
        let entry_version =
            u32::try_from(row.get::<_, i64>(12)?).unwrap_or(ENTRY_FORMAT_VERSION_V1);
        match (telegram_message_id, telegram_file_id) {
            (Some(msg_id), Some(file_id)) => Some(FileReference {
                path: original_path.clone(),
                name,
                size,
                modified_at,
                sha256,
                telegram_message_id: msg_id,
                telegram_file_id: file_id,
                mime_type,
                extension,
                entry_version,
            }),
            _ => None,
        }
    };

    Ok(TrashEntry {
        id,
        original_path,
        deleted_at,
        is_folder,
        file,
    })
}
