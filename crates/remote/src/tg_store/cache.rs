//! Bounded LRU Content Cache storing downloaded files and thumbnails on disk with SQLite
//! access tracking (ADR-0002).

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::dedup::hash_bytes;
use super::error::{StoreError, StoreResult};
use super::schema::{with_conn, with_tx};

/// Default maximum disk budget for the per-account Content Cache (10 GiB).
pub const DEFAULT_CONTENT_CACHE_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Category of an item held in the Content Cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheEntryKind {
    /// Full downloaded document content (may be opened and live-edited).
    File,
    /// Preview thumbnail image.
    Thumbnail,
}

impl CacheEntryKind {
    /// Stable SQLite wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Thumbnail => "thumbnail",
        }
    }

    const fn subdir(self) -> &'static str {
        match self {
            Self::File => "files",
            Self::Thumbnail => "thumbs",
        }
    }
}

/// Usage statistics for the Content Cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentCacheStats {
    /// Sum of tracked cached entry sizes in bytes.
    pub total_bytes: u64,
    /// Sum of bytes held by entries pinned via `Pin to device` (exempt from LRU eviction).
    pub pinned_bytes: u64,
    /// Number of tracked entries.
    pub entry_count: u64,
    /// Configured maximum cache budget in bytes.
    pub max_bytes: u64,
}

/// Outcome of inserting or updating an item in the Content Cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachePutResult {
    /// Absolute disk path where the cached content was written.
    pub path: PathBuf,
    /// Size of the stored entry in bytes.
    pub size_bytes: u64,
    /// Absolute disk paths of older LRU entries evicted to stay within budget.
    pub evicted: Vec<PathBuf>,
}

/// Bounded LRU Content Cache manager combining disk storage with SQLite metadata tracking.
#[derive(Clone)]
pub struct ContentCache {
    conn: Arc<Mutex<Connection>>,
    cache_dir: PathBuf,
    max_bytes: Arc<AtomicU64>,
}

impl ContentCache {
    pub(crate) fn new(
        conn: Arc<Mutex<Connection>>,
        cache_dir: PathBuf,
        max_bytes: u64,
    ) -> StoreResult<Self> {
        fs::create_dir_all(cache_dir.join(CacheEntryKind::File.subdir()))?;
        fs::create_dir_all(cache_dir.join(CacheEntryKind::Thumbnail.subdir()))?;
        with_conn(&conn, |c| {
            c.execute_batch(
                "CREATE TABLE IF NOT EXISTS content_cache_pins (
                    drive_path TEXT PRIMARY KEY,
                    cache_key  TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_content_cache_pins_key
                    ON content_cache_pins(cache_key);",
            )?;
            Ok(())
        })?;
        let effective_max = if max_bytes == DEFAULT_CONTENT_CACHE_MAX_BYTES {
            let persisted: Option<i64> = with_conn(&conn, |c| {
                Ok(c.query_row(
                    "SELECT content_cache_max_bytes FROM sync_meta WHERE id = 1",
                    [],
                    |row| row.get(0),
                )?)
            })?;
            persisted.map_or(max_bytes, |v| v.max(0).cast_unsigned())
        } else {
            max_bytes
        };
        Ok(Self {
            conn,
            cache_dir,
            max_bytes: Arc::new(AtomicU64::new(effective_max)),
        })
    }

    /// Returns the root disk directory managed by this Content Cache.
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Returns the current configured byte limit.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes.load(Ordering::Relaxed)
    }

    /// Updates and persists the maximum byte limit, immediately evicting unpinned
    /// least-recently-used entries until total usage is within `new_max_bytes`.
    pub fn set_max_bytes(&self, new_max_bytes: u64) -> StoreResult<Vec<PathBuf>> {
        self.max_bytes.store(new_max_bytes, Ordering::Relaxed);
        let evicted_rel = with_tx(&self.conn, |tx| {
            tx.execute(
                "UPDATE sync_meta SET content_cache_max_bytes = ?1 WHERE id = 1",
                [new_max_bytes.cast_signed()],
            )?;
            evict_lru_tx(tx, new_max_bytes, None)
        })?;
        Ok(self.remove_disk_files(&evicted_rel))
    }

    /// Marks or clears `Pin to device` on a cached entry so automatic LRU eviction never removes
    /// pinned items. Returns `true` if a matching cached entry existed.
    pub fn set_pinned(
        &self,
        cache_key: &str,
        kind: CacheEntryKind,
        pinned: bool,
    ) -> StoreResult<bool> {
        let updated = with_tx(&self.conn, |tx| {
            let rows = tx.execute(
                "UPDATE content_cache SET pinned = ?1 WHERE cache_key = ?2 AND kind = ?3",
                params![i32::from(pinned), cache_key, kind.as_str()],
            )?;
            Ok(rows > 0)
        })?;
        Ok(updated)
    }

    /// Returns `true` when `(cache_key, kind)` is currently cached and pinned to this device.
    pub fn is_pinned(&self, cache_key: &str, kind: CacheEntryKind) -> StoreResult<bool> {
        let pinned: Option<i64> = with_conn(&self.conn, |conn| {
            Ok(conn
                .query_row(
                    "SELECT pinned FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                    |row| row.get(0),
                )
                .optional()?)
        })?;
        Ok(pinned.is_some_and(|v| v != 0))
    }

    /// Explicitly evicts a cached item's local bytes (`Free up space`), clearing any pin state
    /// while leaving the `Metadata Cache` untouched.
    pub fn free_up_space(&self, cache_key: &str, kind: CacheEntryKind) -> StoreResult<bool> {
        self.remove(cache_key, kind)
    }

    /// Pins `drive_path` to `(cache_key, kind)` so deduplicated copies track per-path pins and
    /// freeing one unpinned copy cannot evict another pinned copy sharing `cache_key`.
    pub fn pin_path(
        &self,
        drive_path: &str,
        cache_key: &str,
        kind: CacheEntryKind,
    ) -> StoreResult<bool> {
        with_tx(&self.conn, |tx| {
            let rows = tx.execute(
                "UPDATE content_cache SET pinned = 1 WHERE cache_key = ?1 AND kind = ?2",
                params![cache_key, kind.as_str()],
            )?;
            if rows > 0 {
                tx.execute(
                    "INSERT INTO content_cache_pins(drive_path, cache_key)
                     VALUES (?1, ?2)
                     ON CONFLICT(drive_path) DO UPDATE SET cache_key = excluded.cache_key",
                    params![drive_path, cache_key],
                )?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    /// Returns `true` when `drive_path` is currently cached and pinned (`Pin to device`).
    pub fn is_path_pinned(
        &self,
        drive_path: &str,
        cache_key: &str,
        kind: CacheEntryKind,
    ) -> StoreResult<bool> {
        with_conn(&self.conn, |conn| {
            let entry_pinned: Option<i64> = conn
                .query_row(
                    "SELECT pinned FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            if !entry_pinned.is_some_and(|v| v != 0) {
                return Ok(false);
            }
            let tracked_total: i64 = conn.query_row(
                "SELECT COUNT(*) FROM content_cache_pins WHERE cache_key = ?1",
                params![cache_key],
                |row| row.get(0),
            )?;
            if tracked_total == 0 {
                // Entry was pinned via legacy `set_pinned` without per-path tracking.
                return Ok(true);
            }
            let matched: i64 = conn.query_row(
                "SELECT COUNT(*) FROM content_cache_pins
                 WHERE drive_path = ?1 AND cache_key = ?2",
                params![drive_path, cache_key],
                |row| row.get(0),
            )?;
            Ok(matched > 0)
        })
    }

    /// Unpins `drive_path` and evicts `(cache_key, kind)` from disk ONLY when no other active path
    /// still pins `cache_key` (protecting deduplicated pinned copies).
    pub fn free_up_space_for_path(
        &self,
        drive_path: &str,
        cache_key: &str,
        kind: CacheEntryKind,
    ) -> StoreResult<bool> {
        let rel_to_delete: Option<String> = with_tx(&self.conn, |tx| {
            let _ = tx.execute(
                "DELETE FROM content_cache_pins WHERE drive_path = ?1",
                params![drive_path],
            )?;
            let remaining_pins: i64 = tx.query_row(
                "SELECT COUNT(*) FROM content_cache_pins WHERE cache_key = ?1",
                params![cache_key],
                |row| row.get(0),
            )?;
            if remaining_pins > 0 {
                return Ok(None);
            }
            let rel: Option<String> = tx
                .query_row(
                    "SELECT rel_path FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            if rel.is_some() {
                tx.execute(
                    "DELETE FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                )?;
            }
            Ok(rel)
        })?;

        if let Some(rel) = rel_to_delete {
            let _ = self.remove_disk_files(&[rel]);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Stores `data` bytes into the Content Cache under `(cache_key, kind)`, updates LRU tracking,
    /// and evicts older entries if needed to stay within `max_bytes`.
    pub fn put_bytes(
        &self,
        cache_key: &str,
        kind: CacheEntryKind,
        extension: Option<&str>,
        data: &[u8],
        now_ms: i64,
    ) -> StoreResult<CachePutResult> {
        validate_cache_key(cache_key)?;
        let rel_path = build_rel_path(cache_key, kind, extension);
        let full_path = self.cache_dir.join(&rel_path);
        write_bytes_atomically(&full_path, data)?;
        let size_bytes = data.len() as u64;
        self.record_and_evict(cache_key, kind, &rel_path, size_bytes, now_ms)
    }

    /// Copies a local file into the Content Cache under `(cache_key, kind)`, updates LRU tracking,
    /// and evicts older entries if needed to stay within `max_bytes`.
    pub fn put_file(
        &self,
        cache_key: &str,
        kind: CacheEntryKind,
        extension: Option<&str>,
        source_path: &Path,
        now_ms: i64,
    ) -> StoreResult<CachePutResult> {
        validate_cache_key(cache_key)?;
        let rel_path = build_rel_path(cache_key, kind, extension);
        let full_path = self.cache_dir.join(&rel_path);
        let size_bytes = copy_file_atomically(source_path, &full_path)?;
        self.record_and_evict(cache_key, kind, &rel_path, size_bytes, now_ms)
    }

    /// Returns `true` when `(cache_key, kind)` is currently cached in SQLite AND present on disk,
    /// without mutating LRU access timestamps or triggering eviction (fast read-only probe for
    /// Explorer status overlays).
    pub fn is_cached_readonly(&self, cache_key: &str, kind: CacheEntryKind) -> StoreResult<bool> {
        let existing: Option<String> = with_conn(&self.conn, |conn| {
            Ok(conn
                .query_row(
                    "SELECT rel_path FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                    |row| row.get(0),
                )
                .optional()?)
        })?;
        Ok(existing.is_some_and(|rel| self.cache_dir.join(rel).is_file()))
    }

    /// Loads `(cache_key -> rel_path)` for all tracked entries of `kind` in a single read-only
    /// SQLite scan so folder-level overlay checks avoid O(N) SQL queries.
    pub fn cached_rel_paths_readonly(
        &self,
        kind: CacheEntryKind,
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        with_conn(&self.conn, |conn| {
            let mut stmt =
                conn.prepare("SELECT cache_key, rel_path FROM content_cache WHERE kind = ?1")?;
            let rows = stmt.query_map([kind.as_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut map = std::collections::HashMap::new();
            for row in rows {
                let (key, rel) = row?;
                map.insert(key, rel);
            }
            Ok(map)
        })
    }

    /// Looks up `(cache_key, kind)`, verifies the file exists on disk, touches its LRU timestamp
    /// and sequence number, and runs eviction if total usage exceeds the configured budget.
    pub fn get(
        &self,
        cache_key: &str,
        kind: CacheEntryKind,
        now_ms: i64,
    ) -> StoreResult<Option<PathBuf>> {
        let max_bytes = self.max_bytes();
        let outcome = with_tx(&self.conn, |tx| {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT rel_path FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                    |row| row.get(0),
                )
                .optional()?;

            let Some(rel_path) = existing else {
                return Ok(None);
            };

            let full = self.cache_dir.join(&rel_path);
            if !full.is_file() {
                tx.execute(
                    "DELETE FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                )?;
                return Ok(None);
            }

            let seq = next_access_seq_tx(tx)?;
            tx.execute(
                "UPDATE content_cache
                 SET last_accessed_at = ?1, access_seq = ?2
                 WHERE cache_key = ?3 AND kind = ?4",
                params![now_ms, seq.cast_signed(), cache_key, kind.as_str()],
            )?;
            let evicted = evict_lru_tx(tx, max_bytes, Some((cache_key, kind.as_str())))?;
            Ok(Some((rel_path, evicted)))
        })?;

        let Some((hit_rel, evicted_rel)) = outcome else {
            return Ok(None);
        };
        let _ = self.remove_disk_files(&evicted_rel);
        Ok(Some(self.cache_dir.join(hit_rel)))
    }

    /// Removes a specific cached entry from both SQLite and disk.
    pub fn remove(&self, cache_key: &str, kind: CacheEntryKind) -> StoreResult<bool> {
        let rel_path: Option<String> = with_tx(&self.conn, |tx| {
            let rel: Option<String> = tx
                .query_row(
                    "SELECT rel_path FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            if rel.is_some() {
                tx.execute(
                    "DELETE FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                )?;
                let _ = tx.execute(
                    "DELETE FROM content_cache_pins WHERE cache_key = ?1",
                    params![cache_key],
                )?;
            }
            Ok(rel)
        })?;

        if let Some(rel) = rel_path {
            let _ = self.remove_disk_files(&[rel]);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Removes all entries from the Content Cache (SQLite rows and disk files).
    pub fn clear(&self) -> StoreResult<()> {
        let all_rel: Vec<String> = with_tx(&self.conn, |tx| {
            let mut rels = Vec::new();
            {
                let mut stmt = tx.prepare("SELECT rel_path FROM content_cache")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for r in rows {
                    rels.push(r?);
                }
            }
            tx.execute("DELETE FROM content_cache", [])?;
            tx.execute("DELETE FROM content_cache_pins", [])?;
            Ok(rels)
        })?;
        let _ = self.remove_disk_files(&all_rel);
        Ok(())
    }

    /// Returns aggregate byte usage, pinned bytes, entry count, and configured budget.
    pub fn stats(&self) -> StoreResult<ContentCacheStats> {
        let (total_bytes, pinned_bytes, entry_count): (i64, i64, i64) =
            with_conn(&self.conn, |conn| {
                Ok(conn.query_row(
                    "SELECT COALESCE(SUM(size_bytes), 0),
                            COALESCE(SUM(CASE WHEN pinned != 0 THEN size_bytes ELSE 0 END), 0),
                            COUNT(*)
                     FROM content_cache",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?)
            })?;
        Ok(ContentCacheStats {
            total_bytes: total_bytes.cast_unsigned(),
            pinned_bytes: pinned_bytes.cast_unsigned(),
            entry_count: entry_count.cast_unsigned(),
            max_bytes: self.max_bytes(),
        })
    }

    fn record_and_evict(
        &self,
        cache_key: &str,
        kind: CacheEntryKind,
        rel_path: &str,
        size_bytes: u64,
        now_ms: i64,
    ) -> StoreResult<CachePutResult> {
        let max_bytes = self.max_bytes();
        let (old_rel, evicted_rel) = with_tx(&self.conn, |tx| {
            let prev_rel: Option<String> = tx
                .query_row(
                    "SELECT rel_path FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
                    params![cache_key, kind.as_str()],
                    |row| row.get(0),
                )
                .optional()?;

            let seq = next_access_seq_tx(tx)?;
            tx.execute(
                "INSERT INTO content_cache(cache_key, kind, rel_path, size_bytes, last_accessed_at, access_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(cache_key, kind) DO UPDATE SET
                    rel_path = excluded.rel_path,
                    size_bytes = excluded.size_bytes,
                    last_accessed_at = excluded.last_accessed_at,
                    access_seq = excluded.access_seq",
                params![
                    cache_key,
                    kind.as_str(),
                    rel_path,
                    size_bytes.cast_signed(),
                    now_ms,
                    seq.cast_signed(),
                ],
            )?;

            let evicted = evict_lru_tx(tx, max_bytes, Some((cache_key, kind.as_str())))?;
            Ok((prev_rel.filter(|prev| prev != rel_path), evicted))
        })?;

        if let Some(stale) = old_rel {
            let _ = self.remove_disk_files(&[stale]);
        }
        let evicted = self.remove_disk_files(&evicted_rel);
        Ok(CachePutResult {
            path: self.cache_dir.join(rel_path),
            size_bytes,
            evicted,
        })
    }

    fn remove_disk_files(&self, rel_paths: &[String]) -> Vec<PathBuf> {
        let mut removed = Vec::with_capacity(rel_paths.len());
        for rel in rel_paths {
            let full = self.cache_dir.join(rel);
            if let Err(err) = fs::remove_file(&full)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                log::warn!(
                    "failed to remove evicted cache file {}: {err}",
                    full.display()
                );
            }
            removed.push(full);
        }
        removed
    }
}

fn validate_cache_key(key: &str) -> StoreResult<()> {
    if key.trim().is_empty() {
        return Err(StoreError::InvalidOperation(
            "content cache key must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn build_rel_path(cache_key: &str, kind: CacheEntryKind, extension: Option<&str>) -> String {
    let digest = hash_bytes(cache_key.as_bytes());
    let safe_ext = extension.map(|ext| {
        ext.trim()
            .trim_start_matches('.')
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(16)
            .collect::<String>()
            .to_ascii_lowercase()
    });
    match safe_ext {
        Some(ext) if !ext.is_empty() => format!("{}/{digest}.{ext}", kind.subdir()),
        _ => format!("{}/{digest}", kind.subdir()),
    }
}

fn next_access_seq_tx(tx: &Transaction<'_>) -> StoreResult<u64> {
    tx.execute(
        "UPDATE sync_meta SET cache_access_seq = cache_access_seq + 1 WHERE id = 1",
        [],
    )?;
    let seq: i64 = tx.query_row(
        "SELECT cache_access_seq FROM sync_meta WHERE id = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(seq.cast_unsigned())
}

fn evict_lru_tx(
    tx: &Transaction<'_>,
    max_bytes: u64,
    protect: Option<(&str, &str)>,
) -> StoreResult<Vec<String>> {
    let mut total: u64 = tx
        .query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM content_cache",
            [],
            |r| r.get::<_, i64>(0),
        )?
        .cast_unsigned();

    if total <= max_bytes {
        return Ok(Vec::new());
    }

    let candidates: Vec<(String, String, String, u64)> = {
        let mut stmt = tx.prepare(
            "SELECT cache_key, kind, rel_path, size_bytes
             FROM content_cache
             WHERE pinned = 0
             ORDER BY last_accessed_at ASC, access_seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, i64>(3)?.cast_unsigned(),
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    let mut evicted = Vec::new();
    for (key, kind, rel_path, size) in candidates {
        if total <= max_bytes {
            break;
        }
        if let Some((pk, pkind)) = protect
            && key == pk
            && kind == pkind
        {
            continue;
        }
        tx.execute(
            "DELETE FROM content_cache WHERE cache_key = ?1 AND kind = ?2",
            params![&key, &kind],
        )?;
        total = total.saturating_sub(size);
        evicted.push(rel_path);
    }

    Ok(evicted)
}

fn write_bytes_atomically(dest: &Path, data: &[u8]) -> StoreResult<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_sibling(dest);
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.flush()?;
    }
    replace_file(&tmp, dest)
}

fn copy_file_atomically(src: &Path, dest: &Path) -> StoreResult<u64> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_sibling(dest);
    let copied = fs::copy(src, &tmp)?;
    replace_file(&tmp, dest)?;
    Ok(copied)
}

fn temp_sibling(dest: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cache_entry");
    dest.with_file_name(format!(".{file_name}.tmp.{}.{n}", std::process::id()))
}

fn replace_file(tmp: &Path, dest: &Path) -> StoreResult<()> {
    // On Windows, `fs::rename` does not overwrite an existing destination file.
    if dest.exists()
        && let Err(err) = fs::remove_file(dest)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        let _ = fs::remove_file(tmp);
        return Err(StoreError::Io(err));
    }
    if let Err(err) = fs::rename(tmp, dest) {
        let _ = fs::remove_file(tmp);
        return Err(StoreError::Io(err));
    }
    Ok(())
}
