//! SQLite connection setup and schema migrations for the ARC Drive per-account database.

use std::path::Path;

use parking_lot::Mutex;
use rusqlite::{Connection, Transaction};

use super::error::StoreResult;

/// Current SQLite schema version stored in `PRAGMA user_version`.
pub(super) const SCHEMA_VERSION: i32 = 2;

const MIGRATION_V1: &str = r"
CREATE TABLE IF NOT EXISTS sync_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0,
    manifest_message_id INTEGER,
    dirty_ops INTEGER NOT NULL DEFAULT 0,
    first_dirty_at INTEGER,
    last_committed_at INTEGER NOT NULL DEFAULT 0,
    cache_access_seq INTEGER NOT NULL DEFAULT 0,
    trash_seq INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO sync_meta (id) VALUES (1);

CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    parent_path TEXT NOT NULL,
    name TEXT NOT NULL,
    is_folder INTEGER NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    modified_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT,
    telegram_message_id INTEGER,
    telegram_file_id TEXT,
    mime_type TEXT,
    extension TEXT NOT NULL DEFAULT '',
    entry_version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_nodes_parent
    ON nodes(parent_path, is_folder DESC, name COLLATE NOCASE ASC);
CREATE INDEX IF NOT EXISTS idx_nodes_sha256
    ON nodes(sha256) WHERE sha256 IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_nodes_msg_id
    ON nodes(telegram_message_id) WHERE telegram_message_id IS NOT NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
    node_id UNINDEXED,
    name,
    path,
    extension,
    size_text,
    modified_date,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS trash_entries (
    id TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    name TEXT NOT NULL,
    is_folder INTEGER NOT NULL,
    deleted_at INTEGER NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    modified_at INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT,
    telegram_message_id INTEGER,
    telegram_file_id TEXT,
    mime_type TEXT,
    extension TEXT NOT NULL DEFAULT '',
    entry_version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_trash_msg_id
    ON trash_entries(telegram_message_id) WHERE telegram_message_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_trash_sha256
    ON trash_entries(sha256) WHERE sha256 IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_trash_deleted
    ON trash_entries(deleted_at DESC, id ASC);

CREATE TABLE IF NOT EXISTS tombstones (
    path TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS upload_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    local_source_path TEXT NOT NULL,
    target_drive_path TEXT NOT NULL,
    collision_policy TEXT NOT NULL,
    is_live_edit INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upload_queue_state
    ON upload_queue(state, next_retry_at, id);

CREATE TABLE IF NOT EXISTS content_cache (
    cache_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    rel_path TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL,
    last_accessed_at INTEGER NOT NULL,
    access_seq INTEGER NOT NULL,
    PRIMARY KEY (cache_key, kind)
);
CREATE INDEX IF NOT EXISTS idx_content_cache_lru
    ON content_cache(last_accessed_at ASC, access_seq ASC);
";

const MIGRATION_V2: &str = r"
ALTER TABLE content_cache ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_meta ADD COLUMN content_cache_max_bytes INTEGER;
ALTER TABLE sync_meta ADD COLUMN last_trash_purge_at INTEGER NOT NULL DEFAULT 0;
";

/// Opens a file-backed SQLite database, creating parent directories if needed, and runs migrations.
pub(crate) fn open_file(path: &Path) -> StoreResult<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path)?;
    configure_and_migrate(&conn, true)?;
    Ok(conn)
}

/// Opens an in-memory SQLite database and runs migrations (primarily for tests).
pub(crate) fn open_in_memory() -> StoreResult<Connection> {
    let conn = Connection::open_in_memory()?;
    configure_and_migrate(&conn, false)?;
    Ok(conn)
}

/// Runs a read or single-statement operation while holding the SQLite connection lock strictly
/// for the duration of `f`.
pub(crate) fn with_conn<T>(
    conn: &Mutex<Connection>,
    f: impl FnOnce(&Connection) -> StoreResult<T>,
) -> StoreResult<T> {
    let guard = conn.lock();
    f(&guard)
}

/// Runs a transactional SQLite operation while holding the connection lock strictly for `f`,
/// committing automatically when `f` returns `Ok`.
pub(crate) fn with_tx<T>(
    conn: &Mutex<Connection>,
    f: impl FnOnce(&Transaction<'_>) -> StoreResult<T>,
) -> StoreResult<T> {
    let mut guard = conn.lock();
    let result = {
        let tx = guard.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        out
    };
    drop(guard);
    Ok(result)
}

fn configure_and_migrate(conn: &Connection, enable_wal: bool) -> StoreResult<()> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 15_000i64)?;
    if enable_wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }

    let current: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if current < 1 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(MIGRATION_V1)?;
        tx.pragma_update(None, "user_version", 1i32)?;
        tx.commit()?;
    }
    if current < 2 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(MIGRATION_V2)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
    }
    Ok(())
}
