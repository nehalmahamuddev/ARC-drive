//! Structured Caption Metadata codec (`[arc-drive:v1]...`) and full Drive Channel recovery
//! rebuilder for when the pinned Manifest is lost or corrupted (ADR-0001).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::error::{StoreError, StoreResult};
use super::manifest::{FileReference, FolderEntry, MANIFEST_SCHEMA_VERSION, Manifest};
use super::path::{
    INBOX_PATH, ancestor_folders, join_path, normalize_non_root_path, sanitize_file_name,
    split_stem_and_ext,
};

/// Magic prefix identifying ARC Drive v1 Caption Metadata inside a Telegram document caption.
pub const CAPTION_PREFIX_V1: &str = "[arc-drive:v1]";

/// Telegram's caption character limit for standard accounts.
pub const MAX_TELEGRAM_CAPTION_CHARS: usize = 1024;

/// Structured metadata embedded in an uploaded Telegram file's caption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptionMetadata {
    /// Canonical Drive path (e.g. `"/Docs/report.pdf"`).
    pub path: String,
    /// File size in bytes.
    pub size: Option<u64>,
    /// File last-modified timestamp in Unix epoch milliseconds.
    pub modified_at: Option<i64>,
    /// Lowercase hex SHA-256 content hash.
    pub sha256: Option<String>,
    /// Optional MIME type.
    pub mime_type: Option<String>,
}

impl CaptionMetadata {
    /// Constructs Caption Metadata from an active [`FileReference`].
    pub fn from_file_ref(file: &FileReference) -> Self {
        Self {
            path: file.path.clone(),
            size: Some(file.size),
            modified_at: Some(file.modified_at),
            sha256: file.sha256.clone(),
            mime_type: file.mime_type.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireCaptionV1 {
    p: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    m: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    h: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    t: Option<String>,
}

/// Encodes [`CaptionMetadata`] into Telegram's `[arc-drive:v1]{...}` caption format.
///
/// Drops the optional MIME type if doing so brings the caption within Telegram's 1024-character
/// limit; returns [`StoreError::CaptionTooLong`] if the required fields still exceed the limit.
pub fn encode_caption(meta: &CaptionMetadata) -> StoreResult<String> {
    let canonical = normalize_non_root_path(&meta.path)?;
    let mut wire = WireCaptionV1 {
        p: canonical,
        s: meta.size,
        m: meta.modified_at,
        h: meta.sha256.as_ref().map(|h| h.to_ascii_lowercase()),
        t: meta.mime_type.clone(),
    };

    let mut encoded = format!("{CAPTION_PREFIX_V1}{}", serde_json::to_string(&wire)?);
    if encoded.chars().count() > MAX_TELEGRAM_CAPTION_CHARS && wire.t.is_some() {
        wire.t = None;
        encoded = format!("{CAPTION_PREFIX_V1}{}", serde_json::to_string(&wire)?);
    }

    let char_len = encoded.chars().count();
    if char_len > MAX_TELEGRAM_CAPTION_CHARS {
        return Err(StoreError::CaptionTooLong {
            len: char_len,
            max: MAX_TELEGRAM_CAPTION_CHARS,
        });
    }
    Ok(encoded)
}

/// Parses ARC Drive v1 Caption Metadata from a Telegram message caption, returning `None` for
/// unmanaged captions or malformed payloads.
pub fn parse_caption(caption: &str) -> Option<CaptionMetadata> {
    parse_caption_strict(caption).ok().flatten()
}

/// Parses ARC Drive v1 Caption Metadata, distinguishing unmanaged captions (`Ok(None)`) from
/// captions carrying the `[arc-drive:v1]` prefix with corrupt JSON or an invalid path (`Err`).
pub fn parse_caption_strict(caption: &str) -> StoreResult<Option<CaptionMetadata>> {
    let Some(payload) = find_v1_payload(caption) else {
        return Ok(None);
    };
    let wire: WireCaptionV1 = serde_json::from_str(payload)
        .map_err(|err| StoreError::MalformedCaption(err.to_string()))?;
    let path = normalize_non_root_path(&wire.p)
        .map_err(|err| StoreError::MalformedCaption(err.to_string()))?;
    Ok(Some(CaptionMetadata {
        path,
        size: wire.s,
        modified_at: wire.m,
        sha256: wire.h.map(|h| h.to_ascii_lowercase()),
        mime_type: wire.t,
    }))
}

fn find_v1_payload(caption: &str) -> Option<&str> {
    for line in caption.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(CAPTION_PREFIX_V1) {
            return Some(rest.trim());
        }
    }
    None
}

/// A message retrieved from the Drive Channel history during Manifest recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelMessage {
    /// Telegram message ID inside the Drive Channel.
    pub message_id: i64,
    /// Telegram remote file identifier (empty for non-file/text messages).
    pub file_id: String,
    /// Original document filename reported by Telegram, if any.
    pub file_name: Option<String>,
    /// File size in bytes.
    pub file_size: u64,
    /// MIME type reported by Telegram, if any.
    pub mime_type: Option<String>,
    /// Message timestamp in Unix epoch milliseconds.
    pub date_ms: i64,
    /// Optional message caption text.
    pub caption: Option<String>,
}

/// Summary and rebuilt [`Manifest`] returned by [`rebuild_manifest_from_history`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Reconstructed Manifest containing all recovered folders, managed files, and `/Inbox` files.
    pub manifest: Manifest,
    /// Number of messages parsed via ARC Drive Caption Metadata.
    pub recovered_managed_files: usize,
    /// Number of unmanaged file messages mapped into virtual `/Inbox`.
    pub recovered_inbox_files: usize,
    /// Number of non-file messages skipped (e.g. text announcements or old Manifest messages).
    pub skipped_messages: usize,
}

/// Rebuilds a complete [`Manifest`] from raw Drive Channel message history when the pinned
/// Manifest is missing or corrupted (ADR-0001).
///
/// Messages are replayed in chronological order `(date_ms, message_id)` so newer uploads to the
/// same path supersede older ones. File messages without valid Caption Metadata are mapped cleanly
/// to the virtual `/Inbox` folder with collision-safe filenames.
pub fn rebuild_manifest_from_history(
    messages: &[ChannelMessage],
    rebuilt_at: i64,
) -> RecoveryReport {
    let mut ordered: Vec<&ChannelMessage> = messages.iter().collect();
    ordered.sort_by_key(|m| (m.date_ms, m.message_id));

    let mut files_by_path: BTreeMap<String, FileReference> = BTreeMap::new();
    let mut folders: BTreeMap<String, FolderEntry> = BTreeMap::new();
    let mut recovered_managed_files = 0usize;
    let mut recovered_inbox_files = 0usize;
    let mut skipped_messages = 0usize;

    for msg in ordered {
        if msg.file_id.is_empty() {
            skipped_messages += 1;
            continue;
        }

        if let Some(meta) = msg.caption.as_deref().and_then(parse_caption) {
            let size = meta.size.unwrap_or(msg.file_size);
            let modified_at = meta.modified_at.unwrap_or(msg.date_ms);
            let mime = meta.mime_type.or_else(|| msg.mime_type.clone());
            if let Ok(file_ref) = FileReference::new(
                &meta.path,
                size,
                modified_at,
                meta.sha256,
                msg.message_id,
                msg.file_id.clone(),
                mime,
            ) {
                ensure_ancestors(&mut folders, &file_ref.path, modified_at);
                files_by_path.insert(file_ref.path.clone(), file_ref);
                recovered_managed_files += 1;
                continue;
            }
        }

        // Unmanaged file posted directly to the Drive Channel -> map to virtual `/Inbox`.
        let base_name = msg.file_name.as_deref().map_or_else(
            || format!("file_{}", msg.message_id),
            |n| sanitize_file_name(n, msg.message_id),
        );
        let target_path = unique_inbox_path(&files_by_path, &base_name);
        if let Ok(file_ref) = FileReference::new(
            &target_path,
            msg.file_size,
            msg.date_ms,
            None,
            msg.message_id,
            msg.file_id.clone(),
            msg.mime_type.clone(),
        ) {
            ensure_folder(&mut folders, INBOX_PATH, msg.date_ms);
            files_by_path.insert(file_ref.path.clone(), file_ref);
            recovered_inbox_files += 1;
        } else {
            skipped_messages += 1;
        }
    }

    let mut manifest = Manifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        revision: 1,
        updated_at: rebuilt_at,
        folders: folders.into_values().collect(),
        files: files_by_path.into_values().collect(),
        trash: Vec::new(),
        tombstones: Vec::new(),
    };
    manifest.canonicalize();

    RecoveryReport {
        manifest,
        recovered_managed_files,
        recovered_inbox_files,
        skipped_messages,
    }
}

fn ensure_ancestors(folders: &mut BTreeMap<String, FolderEntry>, path: &str, ts: i64) {
    if let Ok(ancestors) = ancestor_folders(path) {
        for ancestor in ancestors {
            ensure_folder(folders, &ancestor, ts);
        }
    }
}

fn ensure_folder(folders: &mut BTreeMap<String, FolderEntry>, path: &str, ts: i64) {
    folders
        .entry(path.to_owned())
        .and_modify(|existing| {
            existing.created_at = existing.created_at.min(ts);
            existing.modified_at = existing.modified_at.max(ts);
        })
        .or_insert_with(|| FolderEntry {
            path: path.to_owned(),
            created_at: ts,
            modified_at: ts,
        });
}

fn unique_inbox_path(existing: &BTreeMap<String, FileReference>, base_name: &str) -> String {
    if let Ok(candidate) = join_path(INBOX_PATH, base_name)
        && !existing.contains_key(&candidate)
    {
        return candidate;
    }
    let (stem, dot_ext) = split_stem_and_ext(base_name);
    for n in 2u64.. {
        let numbered = format!("{stem} ({n}){dot_ext}");
        if let Ok(candidate) = join_path(INBOX_PATH, &numbered)
            && !existing.contains_key(&candidate)
        {
            return candidate;
        }
    }
    format!("{INBOX_PATH}/{base_name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caption_round_trip_and_strict_validation() {
        let meta = CaptionMetadata {
            path: "/Projects/ARC/design.pdf".to_owned(),
            size: Some(42_000),
            modified_at: Some(1_700_000_000_000),
            sha256: Some("A".repeat(64)),
            mime_type: Some("application/pdf".to_owned()),
        };

        let encoded = encode_caption(&meta).unwrap();
        assert!(encoded.starts_with(CAPTION_PREFIX_V1));
        assert!(encoded.chars().count() <= MAX_TELEGRAM_CAPTION_CHARS);

        let decoded = parse_caption(&encoded).unwrap();
        assert_eq!(decoded.path, "/Projects/ARC/design.pdf");
        assert_eq!(decoded.size, Some(42_000));
        assert_eq!(decoded.modified_at, Some(1_700_000_000_000));
        assert_eq!(decoded.sha256, Some("a".repeat(64)));
        assert_eq!(decoded.mime_type.as_deref(), Some("application/pdf"));

        // Caption with extra human text on another line still parses.
        let multiline = format!("Uploaded from desktop\n{encoded}");
        assert_eq!(parse_caption(&multiline), Some(decoded));

        // Unmanaged caption -> None.
        assert_eq!(
            parse_caption_strict("Just a photo from my phone").unwrap(),
            None
        );

        // Corrupt prefixed caption -> Err in strict mode, None in lenient mode.
        let corrupt = "[arc-drive:v1]{not-json";
        assert!(parse_caption_strict(corrupt).is_err());
        assert_eq!(parse_caption(corrupt), None);
    }

    #[test]
    fn caption_enforces_telegram_length_limit() {
        let huge = CaptionMetadata {
            path: format!("/{}", "a".repeat(1200)),
            size: Some(1),
            modified_at: Some(1),
            sha256: Some("b".repeat(64)),
            mime_type: Some("text/plain".to_owned()),
        };
        let err = encode_caption(&huge).unwrap_err();
        assert!(matches!(err, StoreError::CaptionTooLong { .. }));
    }

    #[test]
    fn rebuild_recovers_hierarchy_supersedes_old_versions_and_maps_unmanaged_to_inbox() {
        let v1_caption = encode_caption(&CaptionMetadata {
            path: "/Work/Q4/budget.xlsx".to_owned(),
            size: Some(100),
            modified_at: Some(1_000),
            sha256: Some("1".repeat(64)),
            mime_type: Some("application/vnd.ms-excel".to_owned()),
        })
        .unwrap();
        let v2_caption = encode_caption(&CaptionMetadata {
            path: "/Work/Q4/budget.xlsx".to_owned(),
            size: Some(250),
            modified_at: Some(2_000),
            sha256: Some("2".repeat(64)),
            mime_type: Some("application/vnd.ms-excel".to_owned()),
        })
        .unwrap();

        let messages = vec![
            // Deliberately out of chronological order.
            ChannelMessage {
                message_id: 20,
                file_id: "f20".to_owned(),
                file_name: Some("budget.xlsx".to_owned()),
                file_size: 250,
                mime_type: None,
                date_ms: 2_000,
                caption: Some(v2_caption),
            },
            ChannelMessage {
                message_id: 10,
                file_id: "f10".to_owned(),
                file_name: Some("budget.xlsx".to_owned()),
                file_size: 100,
                mime_type: None,
                date_ms: 1_000,
                caption: Some(v1_caption),
            },
            // Text-only channel message (skipped).
            ChannelMessage {
                message_id: 11,
                file_id: String::new(),
                file_name: None,
                file_size: 0,
                mime_type: None,
                date_ms: 1_100,
                caption: Some("Channel created".to_owned()),
            },
            // Two unmanaged files with the same name -> both preserved in /Inbox.
            ChannelMessage {
                message_id: 30,
                file_id: "f30".to_owned(),
                file_name: Some("photo.jpg".to_owned()),
                file_size: 5_000,
                mime_type: Some("image/jpeg".to_owned()),
                date_ms: 3_000,
                caption: Some("from phone".to_owned()),
            },
            ChannelMessage {
                message_id: 31,
                file_id: "f31".to_owned(),
                file_name: Some("photo.jpg".to_owned()),
                file_size: 6_000,
                mime_type: Some("image/jpeg".to_owned()),
                date_ms: 3_100,
                caption: None,
            },
        ];

        let report = rebuild_manifest_from_history(&messages, 9_000);
        assert_eq!(report.recovered_managed_files, 2);
        assert_eq!(report.recovered_inbox_files, 2);
        assert_eq!(report.skipped_messages, 1);

        let folder_paths: Vec<&str> = report
            .manifest
            .folders
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(folder_paths, vec!["/Inbox", "/Work", "/Work/Q4"]);

        let file_paths: Vec<&str> = report
            .manifest
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(
            file_paths,
            vec![
                "/Inbox/photo (2).jpg",
                "/Inbox/photo.jpg",
                "/Work/Q4/budget.xlsx"
            ]
        );

        let budget = report
            .manifest
            .files
            .iter()
            .find(|f| f.path == "/Work/Q4/budget.xlsx")
            .unwrap();
        assert_eq!(budget.telegram_message_id, 20);
        assert_eq!(budget.size, 250);
    }
}
