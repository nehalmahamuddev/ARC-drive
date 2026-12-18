//! Versioned ARC Drive Manifest schema, 3-way/timestamp compare-and-merge, and commit throttling.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::error::{StoreError, StoreResult};
use super::path::{ancestor_folders, extension_of, normalize_non_root_path, split_parent_and_name};

/// Current Manifest JSON schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Entry format version for ADR-0003 plain, unchunked Telegram document uploads.
pub const ENTRY_FORMAT_VERSION_V1: u32 = 1;

const fn default_entry_version() -> u32 {
    ENTRY_FORMAT_VERSION_V1
}

/// An explicit folder entry in the Manifest (including empty folders).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderEntry {
    /// Canonical Drive folder path (e.g. `"/Docs/Invoices"`).
    pub path: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at: i64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub modified_at: i64,
}

impl FolderEntry {
    /// Creates a normalized folder entry.
    pub fn new(path: &str, created_at: i64, modified_at: i64) -> StoreResult<Self> {
        Ok(Self {
            path: normalize_non_root_path(path)?,
            created_at,
            modified_at,
        })
    }
}

/// An active File Reference pointing to a Telegram document message in the Drive Channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReference {
    /// Canonical Drive path (e.g. `"/Docs/report.pdf"`).
    pub path: String,
    /// Display filename (leaf segment of `path`).
    pub name: String,
    /// File size in bytes.
    pub size: u64,
    /// Last modified timestamp in Unix epoch milliseconds.
    pub modified_at: i64,
    /// Lowercase hex SHA-256 content hash (`None` for unmanaged `/Inbox` files before hashing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Message ID in the user's private Drive Channel.
    pub telegram_message_id: i64,
    /// Telegram remote file identifier for download/reference.
    pub telegram_file_id: String,
    /// Optional MIME type (e.g. `"application/pdf"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Lowercase extension without leading dot (e.g. `"pdf"`, or `""`).
    #[serde(default)]
    pub extension: String,
    /// Storage format version (`1` = plain unchunked document per ADR-0003).
    #[serde(default = "default_entry_version")]
    pub entry_version: u32,
}

impl FileReference {
    /// Builds a normalized v1 `FileReference`, deriving `name` and `extension` from `path`.
    pub fn new(
        path: &str,
        size: u64,
        modified_at: i64,
        sha256: Option<String>,
        telegram_message_id: i64,
        telegram_file_id: impl Into<String>,
        mime_type: Option<String>,
    ) -> StoreResult<Self> {
        let canonical = normalize_non_root_path(path)?;
        let (_, name) = split_parent_and_name(&canonical)?;
        let extension = extension_of(&name);
        Ok(Self {
            path: canonical,
            name,
            size,
            modified_at,
            sha256: sha256.map(|h| h.to_ascii_lowercase()),
            telegram_message_id,
            telegram_file_id: telegram_file_id.into(),
            mime_type,
            extension,
            entry_version: ENTRY_FORMAT_VERSION_V1,
        })
    }
}

/// A soft-deleted file or folder held inside the virtual Trash of the Manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashEntry {
    /// Unique identifier for this Trash entry (distinguishes multiple deletions of the same path).
    pub id: String,
    /// Original canonical Drive path before deletion.
    pub original_path: String,
    /// Soft-deletion timestamp in Unix epoch milliseconds.
    pub deleted_at: i64,
    /// True when this Trash entry represents a folder; false for a file.
    pub is_folder: bool,
    /// Underlying file metadata when `is_folder` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileReference>,
}

/// Records a deletion timestamp for a path so multi-device compare-and-merge can distinguish
/// deletions from additions when merging without a common ancestor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Canonical Drive path that was deleted or moved away.
    pub path: String,
    /// Deletion timestamp in Unix epoch milliseconds.
    pub deleted_at: i64,
}

/// Versioned Manifest stored as the pinned JSON record in the Drive Channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Schema format version (`MANIFEST_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Monotonically increasing revision counter.
    pub revision: u64,
    /// Timestamp of this Manifest revision in Unix epoch milliseconds.
    pub updated_at: i64,
    /// Explicit folders (including empty folders).
    #[serde(default)]
    pub folders: Vec<FolderEntry>,
    /// Active File References.
    #[serde(default)]
    pub files: Vec<FileReference>,
    /// Soft-deleted files and folders in virtual Trash.
    #[serde(default)]
    pub trash: Vec<TrashEntry>,
    /// Deletion tombstones used for compare-and-merge conflict resolution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstones: Vec<Tombstone>,
}

/// Conflict record produced when both devices modified the same file path differently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeConflict {
    /// Canonical Drive path where both sides diverged.
    pub path: String,
    /// Entry selected as the winner by last-write-wins ordering.
    pub winner: FileReference,
    /// Superseded entry from the other device.
    pub loser: FileReference,
}

/// Result of comparing and merging local and remote Manifests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeResult {
    /// The merged, canonicalized Manifest.
    pub manifest: Manifest,
    /// Conflicts resolved via last-write-wins (empty on clean merges).
    pub conflicts: Vec<MergeConflict>,
}

/// Configuration for batched/throttled Manifest commits to Telegram (ADR-0001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitThrottleConfig {
    /// Maximum time (ms) dirty mutations wait before a Manifest flush is due.
    pub max_delay_ms: u64,
    /// Maximum number of local dirty mutations before a Manifest flush is due immediately.
    pub max_ops: u64,
}

impl Default for CommitThrottleConfig {
    fn default() -> Self {
        Self {
            max_delay_ms: 5_000,
            max_ops: 10,
        }
    }
}

/// Snapshot of local dirty tracking persisted in SQLite `sync_meta`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirtyState {
    /// Number of local mutations since the last committed Manifest.
    pub dirty_ops: u64,
    /// Timestamp (ms) of the first uncommitted mutation in the current batch.
    pub first_dirty_at: Option<i64>,
    /// Revision number of the last Manifest committed to Telegram.
    pub last_committed_revision: u64,
    /// Timestamp (ms) of the last committed Manifest.
    pub last_committed_at: i64,
    /// Telegram message ID of the pinned Manifest message, if known.
    pub manifest_message_id: Option<i64>,
}

impl DirtyState {
    /// Returns true if a Manifest commit to Telegram should be flushed now according to `config`.
    pub fn should_flush(&self, config: CommitThrottleConfig, now_ms: i64) -> bool {
        if self.dirty_ops == 0 {
            return false;
        }
        if config.max_ops == 0 || self.dirty_ops >= config.max_ops {
            return true;
        }
        match self.first_dirty_at {
            Some(first) => {
                let elapsed = now_ms.saturating_sub(first);
                elapsed >= 0 && elapsed.cast_unsigned() >= config.max_delay_ms
            }
            None => true,
        }
    }
}

impl Manifest {
    /// Creates an empty v1 Manifest at revision 0.
    pub fn empty(now_ms: i64) -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            revision: 0,
            updated_at: now_ms,
            folders: Vec::new(),
            files: Vec::new(),
            trash: Vec::new(),
            tombstones: Vec::new(),
        }
    }

    /// Sorts all collections deterministically so serialized Manifests are stable.
    pub fn canonicalize(&mut self) {
        self.folders.sort_by(|a, b| a.path.cmp(&b.path));
        self.folders.dedup_by(|a, b| a.path == b.path);
        self.files.sort_by(|a, b| a.path.cmp(&b.path));
        self.files.dedup_by(|a, b| a.path == b.path);
        self.trash.sort_by(|a, b| {
            b.deleted_at
                .cmp(&a.deleted_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        self.trash.dedup_by(|a, b| a.id == b.id);
        self.tombstones.sort_by(|a, b| a.path.cmp(&b.path));
        self.tombstones.dedup_by(|a, b| a.path == b.path);
    }

    /// Serializes this Manifest to compact, deterministic JSON.
    pub fn to_json(&self) -> StoreResult<String> {
        let mut copy = self.clone();
        copy.canonicalize();
        Ok(serde_json::to_string(&copy)?)
    }

    /// Deserializes and validates a Manifest from JSON, normalizing paths and checking version.
    pub fn from_json(json: &str) -> StoreResult<Self> {
        let mut manifest: Self = serde_json::from_str(json)?;
        if manifest.schema_version == 0 || manifest.schema_version > MANIFEST_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedManifestVersion {
                found: manifest.schema_version,
                max_supported: MANIFEST_SCHEMA_VERSION,
            });
        }
        for folder in &mut manifest.folders {
            folder.path = normalize_non_root_path(&folder.path)?;
        }
        for file in &mut manifest.files {
            file.path = normalize_non_root_path(&file.path)?;
            let (_, name) = split_parent_and_name(&file.path)?;
            if file.name.is_empty() {
                file.name = name;
            }
            if file.extension.is_empty() {
                file.extension = extension_of(&file.name);
            }
            if let Some(hash) = &mut file.sha256 {
                *hash = hash.to_ascii_lowercase();
            }
        }
        for entry in &mut manifest.trash {
            entry.original_path = normalize_non_root_path(&entry.original_path)?;
            if let Some(file) = &mut entry.file {
                file.path = normalize_non_root_path(&file.path)?;
                if let Some(hash) = &mut file.sha256 {
                    *hash = hash.to_ascii_lowercase();
                }
            }
        }
        for tomb in &mut manifest.tombstones {
            tomb.path = normalize_non_root_path(&tomb.path)?;
        }
        manifest.canonicalize();
        Ok(manifest)
    }

    /// Performs a clean 3-way (when `base` is present) or timestamp-based compare-and-merge
    /// between `local` and `remote` Manifests.
    pub fn merge(base: Option<&Self>, local: &Self, remote: &Self) -> MergeResult {
        let local_tombs = index_tombstones(local);
        let remote_tombs = index_tombstones(remote);

        let (merged_files, conflicts) =
            merge_files(base, local, remote, &local_tombs, &remote_tombs);
        let merged_folders = merge_folders(
            base,
            local,
            remote,
            &local_tombs,
            &remote_tombs,
            &merged_files,
        );
        let merged_trash = merge_trash(base, local, remote);
        let merged_tombs =
            merge_tombstones(&local_tombs, &remote_tombs, &merged_files, &merged_folders);

        let max_rev = local.revision.max(remote.revision);
        let updated_at = local.updated_at.max(remote.updated_at);

        let mut manifest = Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            revision: max_rev,
            updated_at,
            folders: merged_folders.into_values().collect(),
            files: merged_files.into_values().collect(),
            trash: merged_trash.into_values().collect(),
            tombstones: merged_tombs
                .into_iter()
                .map(|(path, deleted_at)| Tombstone { path, deleted_at })
                .collect(),
        };
        manifest.canonicalize();

        let mut remote_norm = remote.clone();
        remote_norm.canonicalize();
        let content_differs_from_remote = manifest.folders != remote_norm.folders
            || manifest.files != remote_norm.files
            || manifest.trash != remote_norm.trash;
        if content_differs_from_remote {
            manifest.revision = max_rev.saturating_add(1);
        }

        MergeResult {
            manifest,
            conflicts,
        }
    }
}

fn merge_files(
    base: Option<&Manifest>,
    local: &Manifest,
    remote: &Manifest,
    local_tombs: &BTreeMap<String, i64>,
    remote_tombs: &BTreeMap<String, i64>,
) -> (BTreeMap<String, FileReference>, Vec<MergeConflict>) {
    let base_files = index_files(base);
    let local_files = index_files(Some(local));
    let remote_files = index_files(Some(remote));

    let mut merged = BTreeMap::new();
    let mut conflicts = Vec::new();
    let all_paths: BTreeSet<&str> = local_files
        .keys()
        .chain(remote_files.keys())
        .map(String::as_str)
        .collect();

    for path in all_paths {
        let b = base_files.get(path);
        match (local_files.get(path), remote_files.get(path)) {
            (Some(lf), Some(rf)) => {
                if lf == rf {
                    merged.insert(path.to_owned(), (*lf).clone());
                } else if b.is_some_and(|bf| *bf == *lf) {
                    merged.insert(path.to_owned(), (*rf).clone());
                } else if b.is_some_and(|bf| *bf == *rf) {
                    merged.insert(path.to_owned(), (*lf).clone());
                } else {
                    let (winner, loser) = pick_newer_file(lf, rf);
                    conflicts.push(MergeConflict {
                        path: path.to_owned(),
                        winner: winner.clone(),
                        loser,
                    });
                    merged.insert(path.to_owned(), winner);
                }
            }
            (Some(lf), None) => {
                let deleted_by_remote = match b {
                    Some(bf) if *bf == *lf => true,
                    Some(_) | None => remote_tombs
                        .get(path)
                        .is_some_and(|&del| del > lf.modified_at),
                };
                if !deleted_by_remote {
                    merged.insert(path.to_owned(), (*lf).clone());
                }
            }
            (None, Some(rf)) => {
                let deleted_by_local = match b {
                    Some(bf) if *bf == *rf => true,
                    Some(_) | None => local_tombs
                        .get(path)
                        .is_some_and(|&del| del > rf.modified_at),
                };
                if !deleted_by_local {
                    merged.insert(path.to_owned(), (*rf).clone());
                }
            }
            (None, None) => {}
        }
    }
    (merged, conflicts)
}

fn merge_folders(
    base: Option<&Manifest>,
    local: &Manifest,
    remote: &Manifest,
    local_tombs: &BTreeMap<String, i64>,
    remote_tombs: &BTreeMap<String, i64>,
    merged_files: &BTreeMap<String, FileReference>,
) -> BTreeMap<String, FolderEntry> {
    let base_folders = index_folders(base);
    let local_folders = index_folders(Some(local));
    let remote_folders = index_folders(Some(remote));
    let mut merged: BTreeMap<String, FolderEntry> = BTreeMap::new();

    let all_paths: BTreeSet<&str> = local_folders
        .keys()
        .chain(remote_folders.keys())
        .map(String::as_str)
        .collect();

    for path in all_paths {
        let b = base_folders.get(path);
        match (local_folders.get(path), remote_folders.get(path)) {
            (Some(lf), Some(rf)) => {
                merged.insert(
                    path.to_owned(),
                    FolderEntry {
                        path: path.to_owned(),
                        created_at: lf.created_at.min(rf.created_at),
                        modified_at: lf.modified_at.max(rf.modified_at),
                    },
                );
            }
            (Some(lf), None) => {
                let deleted_by_remote = match b {
                    Some(_) => remote_tombs
                        .get(path)
                        .is_none_or(|&del| lf.modified_at <= del),
                    None => remote_tombs
                        .get(path)
                        .is_some_and(|&del| del > lf.modified_at),
                };
                if !deleted_by_remote {
                    merged.insert(path.to_owned(), (*lf).clone());
                }
            }
            (None, Some(rf)) => {
                let deleted_by_local = match b {
                    Some(_) => local_tombs
                        .get(path)
                        .is_none_or(|&del| rf.modified_at <= del),
                    None => local_tombs
                        .get(path)
                        .is_some_and(|&del| del > rf.modified_at),
                };
                if !deleted_by_local {
                    merged.insert(path.to_owned(), (*rf).clone());
                }
            }
            (None, None) => {}
        }
    }

    // Guarantee every ancestor folder of every surviving file exists.
    for file in merged_files.values() {
        if let Ok(ancestors) = ancestor_folders(&file.path) {
            for folder_path in ancestors {
                merged.entry(folder_path.clone()).or_insert(FolderEntry {
                    path: folder_path,
                    created_at: file.modified_at,
                    modified_at: file.modified_at,
                });
            }
        }
    }
    merged
}

fn merge_trash(
    base: Option<&Manifest>,
    local: &Manifest,
    remote: &Manifest,
) -> BTreeMap<String, TrashEntry> {
    let base_trash = index_trash(base);
    let local_trash = index_trash(Some(local));
    let remote_trash = index_trash(Some(remote));
    let mut merged = BTreeMap::new();

    let all_ids: BTreeSet<&str> = local_trash
        .keys()
        .chain(remote_trash.keys())
        .map(String::as_str)
        .collect();

    for id in all_ids {
        let in_base = base_trash.contains_key(id);
        match (local_trash.get(id), remote_trash.get(id)) {
            (Some(lt), Some(rt)) => {
                let chosen = if lt.deleted_at >= rt.deleted_at {
                    (*lt).clone()
                } else {
                    (*rt).clone()
                };
                merged.insert(id.to_owned(), chosen);
            }
            (Some(lt), None) if !in_base => {
                merged.insert(id.to_owned(), (*lt).clone());
            }
            (None, Some(rt)) if !in_base => {
                merged.insert(id.to_owned(), (*rt).clone());
            }
            _ => {}
        }
    }
    merged
}

fn merge_tombstones(
    local_tombs: &BTreeMap<String, i64>,
    remote_tombs: &BTreeMap<String, i64>,
    merged_files: &BTreeMap<String, FileReference>,
    merged_folders: &BTreeMap<String, FolderEntry>,
) -> BTreeMap<String, i64> {
    let mut merged: BTreeMap<String, i64> = BTreeMap::new();
    for (path, &ts) in local_tombs.iter().chain(remote_tombs.iter()) {
        merged
            .entry(path.clone())
            .and_modify(|cur| *cur = (*cur).max(ts))
            .or_insert(ts);
    }
    merged.retain(|path, &mut del_ts| {
        let active_file_newer = merged_files
            .get(path)
            .is_some_and(|f| f.modified_at >= del_ts);
        let active_folder_newer = merged_folders
            .get(path)
            .is_some_and(|f| f.modified_at >= del_ts);
        !(active_file_newer || active_folder_newer)
    });
    merged
}

fn index_files(manifest: Option<&Manifest>) -> BTreeMap<String, &FileReference> {
    let mut map = BTreeMap::new();
    if let Some(m) = manifest {
        for f in &m.files {
            map.insert(f.path.clone(), f);
        }
    }
    map
}

fn index_folders(manifest: Option<&Manifest>) -> BTreeMap<String, &FolderEntry> {
    let mut map = BTreeMap::new();
    if let Some(m) = manifest {
        for f in &m.folders {
            map.insert(f.path.clone(), f);
        }
    }
    map
}

fn index_trash(manifest: Option<&Manifest>) -> BTreeMap<String, &TrashEntry> {
    let mut map = BTreeMap::new();
    if let Some(m) = manifest {
        for t in &m.trash {
            map.insert(t.id.clone(), t);
        }
    }
    map
}

fn index_tombstones(manifest: &Manifest) -> BTreeMap<String, i64> {
    let mut map = BTreeMap::new();
    for t in &manifest.tombstones {
        map.entry(t.path.clone())
            .and_modify(|cur: &mut i64| *cur = (*cur).max(t.deleted_at))
            .or_insert(t.deleted_at);
    }
    map
}

fn pick_newer_file(a: &FileReference, b: &FileReference) -> (FileReference, FileReference) {
    let key_a = (
        a.modified_at,
        a.telegram_message_id,
        a.telegram_file_id.as_str(),
        a.sha256.as_deref().unwrap_or(""),
    );
    let key_b = (
        b.modified_at,
        b.telegram_message_id,
        b.telegram_file_id.as_str(),
        b.sha256.as_deref().unwrap_or(""),
    );
    if key_a >= key_b {
        (a.clone(), b.clone())
    } else {
        (b.clone(), a.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_file(path: &str, msg_id: i64, modified_at: i64, hash: &str) -> FileReference {
        FileReference::new(
            path,
            1024,
            modified_at,
            Some(hash.to_owned()),
            msg_id,
            format!("remote_{msg_id}"),
            Some("application/pdf".to_owned()),
        )
        .unwrap()
    }

    #[test]
    fn manifest_round_trip_and_version_guard() {
        let mut m = Manifest::empty(1_000);
        m.revision = 4;
        m.folders
            .push(FolderEntry::new("/EmptyFolder", 900, 900).unwrap());
        m.files
            .push(sample_file("/Docs/spec.pdf", 42, 1_000, "abcd"));
        m.trash.push(TrashEntry {
            id: "trash:1".to_owned(),
            original_path: "/Old/note.txt".to_owned(),
            deleted_at: 950,
            is_folder: false,
            file: Some(sample_file("/Old/note.txt", 41, 800, "ef01")),
        });

        let json = m.to_json().unwrap();
        let parsed = Manifest::from_json(&json).unwrap();
        assert_eq!(parsed.schema_version, MANIFEST_SCHEMA_VERSION);
        assert_eq!(parsed.revision, 4);
        assert_eq!(parsed.folders.len(), 1);
        assert_eq!(parsed.files.len(), 1);
        assert_eq!(parsed.files[0].extension, "pdf");
        assert_eq!(parsed.trash.len(), 1);

        let future = r#"{"schema_version":99,"revision":1,"updated_at":0}"#;
        let err = Manifest::from_json(future).unwrap_err();
        assert!(matches!(
            err,
            StoreError::UnsupportedManifestVersion { found: 99, .. }
        ));
    }

    #[test]
    fn three_way_merge_preserves_independent_adds_deletes_and_resolves_conflicts() {
        let mut base = Manifest::empty(1_000);
        base.revision = 1;
        base.folders
            .push(FolderEntry::new("/EmptyKeep", 900, 900).unwrap());
        base.folders
            .push(FolderEntry::new("/EmptyDropOnRemote", 900, 900).unwrap());
        base.files
            .push(sample_file("/shared.pdf", 10, 1_000, "h10"));
        base.files
            .push(sample_file("/delete_on_local.pdf", 11, 1_000, "h11"));
        base.files
            .push(sample_file("/conflict.pdf", 12, 1_000, "h12"));

        let mut local = base.clone();
        local.revision = 2;
        local.updated_at = 2_000;
        local.files.retain(|f| f.path != "/delete_on_local.pdf");
        local.tombstones.push(Tombstone {
            path: "/delete_on_local.pdf".to_owned(),
            deleted_at: 2_000,
        });
        local
            .files
            .push(sample_file("/local_new.pdf", 20, 2_000, "h20"));
        local.files.retain(|f| f.path != "/conflict.pdf");
        local
            .files
            .push(sample_file("/conflict.pdf", 21, 2_100, "h_local"));

        let mut remote = base.clone();
        remote.revision = 2;
        remote.updated_at = 2_500;
        remote.folders.retain(|f| f.path != "/EmptyDropOnRemote");
        remote.tombstones.push(Tombstone {
            path: "/EmptyDropOnRemote".to_owned(),
            deleted_at: 2_200,
        });
        remote
            .files
            .push(sample_file("/RemoteDir/new.pdf", 30, 2_300, "h30"));
        remote.files.retain(|f| f.path != "/conflict.pdf");
        remote
            .files
            .push(sample_file("/conflict.pdf", 31, 2_500, "h_remote"));

        let merged = Manifest::merge(Some(&base), &local, &remote);
        assert_eq!(merged.manifest.revision, 3);
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.conflicts[0].path, "/conflict.pdf");
        assert_eq!(merged.conflicts[0].winner.telegram_message_id, 31);
        assert_eq!(merged.conflicts[0].loser.telegram_message_id, 21);

        let file_paths: Vec<&str> = merged
            .manifest
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(
            file_paths,
            vec![
                "/RemoteDir/new.pdf",
                "/conflict.pdf",
                "/local_new.pdf",
                "/shared.pdf"
            ]
        );

        let folder_paths: Vec<&str> = merged
            .manifest
            .folders
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(folder_paths, vec!["/EmptyKeep", "/RemoteDir"]);
    }

    #[test]
    fn dirty_state_throttles_by_ops_and_delay() {
        let cfg = CommitThrottleConfig {
            max_delay_ms: 5_000,
            max_ops: 3,
        };
        let clean = DirtyState {
            dirty_ops: 0,
            first_dirty_at: None,
            last_committed_revision: 1,
            last_committed_at: 1_000,
            manifest_message_id: Some(99),
        };
        assert!(!clean.should_flush(cfg, 10_000));

        let pending = DirtyState {
            dirty_ops: 2,
            first_dirty_at: Some(1_000),
            ..clean
        };
        assert!(!pending.should_flush(cfg, 5_999));
        assert!(pending.should_flush(cfg, 6_000));

        let batch_full = DirtyState {
            dirty_ops: 3,
            first_dirty_at: Some(1_000),
            ..clean
        };
        assert!(batch_full.should_flush(cfg, 1_001));
    }
}
