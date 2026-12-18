//! Drive Channel discovery/creation, Manifest hydration & 3-way merge, Caption Metadata
//! recovery + virtual `/Inbox`, missing-message reconciliation, and throttled Manifest commits
//! with `FLOOD_WAIT` backoff.

use std::collections::HashSet;
use std::time::Duration;

use crate::error::{RemoteError, RemoteResult};
use crate::tg::{ManifestFlushResult, SyncReport, TelegramDrive, now_epoch_ms};
use crate::tg_ffi::{
    DownloadOptions, DriveChannel, TdError, TdMessage, TdMessageContent, UploadDocumentRequest,
};
use crate::tg_store::{
    CacheEntryKind, ChannelMessage, CollisionPolicy, FileReference, INBOX_PATH, Manifest,
    normalize_non_root_path, parse_caption, rebuild_manifest_from_history,
};

/// Telegram plain-text message character limit; larger Manifests fall back to document upload.
const MAX_TEXT_MANIFEST_CHARS: usize = 4096;

/// Caption prefix marking a document-backed Manifest message so `/Inbox` and history recovery
/// never mistake historical Manifest documents for unmanaged user files.
pub(crate) const MANIFEST_DOCUMENT_MARKER: &str = "[arc-drive:manifest:v1]";

/// Maximum `FLOOD_WAIT` duration (seconds) that `retry_flood_wait` will synchronously sleep for
/// when `sleep_on_flood_wait` is enabled; longer waits return immediately instead of stalling a
/// worker thread for minutes.
const MAX_SYNC_FLOOD_WAIT_SLEEP_SECS: u64 = 15;

impl TelegramDrive {
    /// Discovers an existing private `ARC Drive` channel (`[arc-drive:v1]`) or automatically
    /// creates one if none exists, caching the result on this instance (ADR-0001).
    pub fn ensure_drive_channel(&self) -> RemoteResult<DriveChannel> {
        if let Some(existing) = self.drive_channel() {
            return Ok(existing);
        }
        self.require_ready()?;
        let _guard = self.channel_lock.lock();
        if let Some(existing) = self.drive_channel() {
            return Ok(existing);
        }
        let channel = if let Some(proxy) = self.remote_proxy() {
            proxy.ensure_drive_channel()?
        } else {
            self.local_client()?
                .find_or_create_drive_channel(self.config.chat_list_limit)?
        };
        self.runtime.lock().drive_channel = Some(channel.clone());
        Ok(channel)
    }

    /// Synchronizes the local SQLite Metadata Cache and FTS5 index with the Drive Channel.
    ///
    /// - Fast path: downloads the pinned Manifest message and hydrates (or 3-way merges if local
    ///   uncommitted changes exist).
    /// - Recovery fallback: if the pinned Manifest is missing or corrupted, scans the full Drive
    ///   Channel history, reconstructs folders and files from Caption Metadata, maps unmanaged
    ///   files into virtual `/Inbox`, hydrates SQLite, and pins the rebuilt Manifest.
    pub fn sync(&self) -> RemoteResult<SyncReport> {
        self.sync_at(now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::sync`] for testing.
    pub fn sync_at(&self, now_ms: i64) -> RemoteResult<SyncReport> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            let report = proxy.sync_at(now_ms)?;
            self.runtime.lock().drive_channel = Some(report.channel.clone());
            return Ok(report);
        }
        let channel = self.ensure_drive_channel()?;

        let pinned = self
            .local_client()?
            .get_chat_pinned_message(channel.chat_id)?;
        if let Some(pinned_msg) = pinned
            && let Some(remote_manifest) = self.decode_manifest_message(&pinned_msg)
        {
            return self.hydrate_or_merge_remote_manifest(
                channel,
                pinned_msg.id,
                remote_manifest,
                now_ms,
            );
        }

        self.recover_from_channel_history_at(channel, now_ms)
    }

    /// Scans Drive Channel history for unmanaged document messages (posted directly in Telegram
    /// without `[arc-drive:v1]` Caption Metadata) that are not yet tracked in active files or
    /// Trash, and surfaces them under virtual `/Inbox`.
    pub fn sync_inbox(&self) -> RemoteResult<usize> {
        self.sync_inbox_at(now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::sync_inbox`] for testing.
    pub fn sync_inbox_at(&self, now_ms: i64) -> RemoteResult<usize> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.sync_inbox_at(now_ms);
        }
        let channel = self.ensure_drive_channel()?;
        let history = self.fetch_full_channel_history(channel.chat_id)?;

        let mut added = 0usize;
        self.with_store(|store| {
            let meta = store.metadata();
            for msg in &history {
                let Some(doc) = msg.document() else {
                    continue;
                };
                if is_manifest_document_caption(msg.caption.as_deref())
                    || msg.caption.as_deref().and_then(parse_caption).is_some()
                {
                    continue;
                }
                if meta.message_ref_count(msg.id)? > 0 {
                    continue;
                }

                let file_name = if doc.file_name.trim().is_empty() {
                    format!("file_{}", msg.id)
                } else {
                    doc.file_name.replace(['/', '\\', '\0'], "_")
                };
                let candidate = format!("{INBOX_PATH}/{file_name}");
                let Some(resolved) =
                    meta.resolve_collision_path(&candidate, CollisionPolicy::KeepBoth)?
                else {
                    continue;
                };
                let size = if doc.file.size > 0 {
                    doc.file.size
                } else {
                    doc.file.expected_size
                };
                let remote_id = document_file_id(doc);
                let mime = (!doc.mime_type.is_empty()).then(|| doc.mime_type.clone());
                let file_ref = FileReference::new(
                    &resolved,
                    size,
                    msg.date.saturating_mul(1_000),
                    None,
                    msg.id,
                    remote_id,
                    mime,
                )?;
                let _ = meta.upsert_file(file_ref, now_ms)?;
                added += 1;
            }
            Ok(())
        })?;

        if added > 0 {
            let _ = self.maybe_flush_manifest_at(now_ms)?;
        }
        Ok(added)
    }

    /// Reconciles a broken Manifest entry whose underlying Telegram message was manually deleted
    /// outside ARC Drive (ADR-0001).
    ///
    /// Removes the active file reference from SQLite without calling TDLib `deleteMessages`,
    /// evicts any stale Content Cache entry, and triggers a throttled Manifest check.
    /// Returns `Ok(true)` if a file entry was removed, or `Ok(false)` if not found / folder.
    pub fn reconcile_missing_message(&self, drive_path: &str) -> RemoteResult<bool> {
        self.reconcile_missing_message_at(drive_path, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::reconcile_missing_message`] for testing.
    pub fn reconcile_missing_message_at(
        &self,
        drive_path: &str,
        now_ms: i64,
    ) -> RemoteResult<bool> {
        if let Some(proxy) = self.remote_proxy() {
            return proxy.reconcile_missing_message_at(drive_path, now_ms);
        }
        let canonical = normalize_non_root_path(drive_path)?;
        let removed = self.with_store(|store| {
            let Some(node) = store.metadata().stat(&canonical)? else {
                return Ok(None);
            };
            if node.is_folder {
                return Ok(None);
            }
            let _ = store
                .metadata()
                .permanently_delete_active(&canonical, now_ms)?;
            let cache_key = cache_key_for_node(&node);
            if let Some(key) = cache_key {
                let _ = store.content_cache().remove(&key, CacheEntryKind::File);
                let _ = store
                    .content_cache()
                    .remove(&key, CacheEntryKind::Thumbnail);
            }
            Ok(Some(()))
        })?;

        if removed.is_some() && self.is_online() {
            let _ = self.maybe_flush_manifest_at(now_ms);
        }
        Ok(removed.is_some())
    }

    /// Flushes and pins a new Manifest revision if local dirty mutations have reached the
    /// configured batch size or delay throttle (ADR-0001).
    pub fn maybe_flush_manifest(&self) -> RemoteResult<Option<ManifestFlushResult>> {
        self.maybe_flush_manifest_at(now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::maybe_flush_manifest`] for testing.
    ///
    /// Returns `Ok(None)` without blocking when:
    /// - the drive is offline or a foreground upload batch is actively running,
    /// - another Manifest flush is already in progress,
    /// - a prior Telegram `FLOOD_WAIT` cooldown has not elapsed yet, or
    /// - Telegram responds with `FLOOD_WAIT` (recording the cooldown deadline for the next tick).
    pub fn maybe_flush_manifest_at(
        &self,
        now_ms: i64,
    ) -> RemoteResult<Option<ManifestFlushResult>> {
        if let Some(proxy) = self.remote_proxy() {
            return proxy.maybe_flush_manifest_at(now_ms);
        }
        if !self.is_online() || self.has_foreground_uploads() {
            return Ok(None);
        }
        if now_ms < self.runtime.lock().manifest_cooldown_until_ms {
            return Ok(None);
        }
        let Some(_manifest_guard) = self.manifest_lock.try_lock() else {
            return Ok(None);
        };
        if !self.is_online()
            || self.has_foreground_uploads()
            || now_ms < self.runtime.lock().manifest_cooldown_until_ms
        {
            return Ok(None);
        }
        let due = self.with_store(|store| Ok(store.metadata().should_flush_manifest(now_ms)?))?;
        if !due {
            return Ok(None);
        }
        match self.flush_manifest_locked(now_ms, false) {
            Ok(result) => Ok(Some(result)),
            Err(ManifestCommitError::FloodWait { retry_after_secs }) => {
                self.record_manifest_cooldown(now_ms, retry_after_secs);
                Ok(None)
            }
            Err(ManifestCommitError::Other(err)) => Err(err),
        }
    }

    /// Immediately commits and pins the local Manifest to Telegram with compare-and-merge against
    /// any concurrent remote revision and automatic `FLOOD_WAIT` backoff retry (ADR-0001).
    pub fn flush_manifest_now(&self) -> RemoteResult<ManifestFlushResult> {
        self.flush_manifest_now_at(now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::flush_manifest_now`] for testing.
    pub fn flush_manifest_now_at(&self, now_ms: i64) -> RemoteResult<ManifestFlushResult> {
        self.require_ready()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.flush_manifest_now_at(now_ms);
        }
        let _manifest_guard = self.manifest_lock.lock();
        match self.flush_manifest_locked(now_ms, true) {
            Ok(result) => Ok(result),
            Err(ManifestCommitError::FloodWait { retry_after_secs }) => {
                self.record_manifest_cooldown(now_ms, retry_after_secs);
                Err(RemoteError::Server(
                    TdError::FloodWait {
                        retry_after_secs,
                        message: format!("FLOOD_WAIT_{retry_after_secs}"),
                    }
                    .to_string(),
                ))
            }
            Err(ManifestCommitError::Other(err)) => Err(err),
        }
    }

    fn record_manifest_cooldown(&self, now_ms: i64, retry_after_secs: u64) {
        let delay_ms = i64::try_from(retry_after_secs.max(1))
            .unwrap_or(60)
            .saturating_mul(1_000);
        let until = now_ms.saturating_add(delay_ms);
        let mut rt = self.runtime.lock();
        rt.manifest_cooldown_until_ms = rt.manifest_cooldown_until_ms.max(until);
    }

    fn flush_manifest_locked(
        &self,
        now_ms: i64,
        allow_blocking_retry: bool,
    ) -> Result<ManifestFlushResult, ManifestCommitError> {
        self.require_ready().map_err(ManifestCommitError::Other)?;
        let channel = self
            .ensure_drive_channel()
            .map_err(ManifestCommitError::Other)?;

        let (dirty, mut candidate) = self
            .with_store(|store| {
                let meta = store.metadata();
                Ok((meta.dirty_state()?, meta.prepare_manifest_commit(now_ms)?))
            })
            .map_err(ManifestCommitError::Other)?;

        let mut merged_with_remote = false;
        let mut conflicts = Vec::new();

        let client = self.local_client().map_err(ManifestCommitError::Other)?;
        if let Some(pinned_msg) = client
            .get_chat_pinned_message(channel.chat_id)
            .map_err(|err| ManifestCommitError::from_td(err, allow_blocking_retry))?
            && let Some(remote_manifest) = self.decode_manifest_message(&pinned_msg)
        {
            if remote_manifest.revision == dirty.last_committed_revision {
                candidate.revision = remote_manifest
                    .revision
                    .max(dirty.last_committed_revision)
                    .saturating_add(1);
            } else {
                let base = self.runtime.lock().last_synced_manifest.clone();
                let merged = Manifest::merge(base.as_ref(), &candidate, &remote_manifest);
                candidate = merged.manifest;
                conflicts = merged.conflicts;
                if candidate.revision <= remote_manifest.revision {
                    candidate.revision = remote_manifest.revision.saturating_add(1);
                }
                merged_with_remote = true;
            }
        }

        let pinned_msg_id =
            self.commit_and_pin_manifest_inner(channel.chat_id, &candidate, allow_blocking_retry)?;

        self.with_store(|store| {
            if merged_with_remote {
                store
                    .metadata()
                    .hydrate_from_manifest(&candidate, Some(pinned_msg_id))?;
            } else {
                store.metadata().mark_manifest_committed(
                    candidate.revision,
                    pinned_msg_id,
                    now_ms,
                )?;
            }
            Ok(())
        })
        .map_err(ManifestCommitError::Other)?;

        {
            let mut rt = self.runtime.lock();
            rt.last_synced_manifest = Some(candidate.clone());
            rt.manifest_cooldown_until_ms = 0;
        }

        Ok(ManifestFlushResult {
            revision: candidate.revision,
            message_id: pinned_msg_id,
            conflicts,
        })
    }

    // ─── Internal sync & commit helpers ───────────────────────────────────────────────────────

    fn hydrate_or_merge_remote_manifest(
        &self,
        channel: DriveChannel,
        pinned_message_id: i64,
        remote_manifest: Manifest,
        now_ms: i64,
    ) -> RemoteResult<SyncReport> {
        let (dirty, local_manifest) = self.with_store(|store| {
            let meta = store.metadata();
            let dirty = meta.dirty_state()?;
            let local = if dirty.dirty_ops > 0 {
                Some(meta.export_manifest(now_ms)?)
            } else {
                None
            };
            Ok((dirty, local))
        })?;

        if let Some(local) = local_manifest
            && dirty.dirty_ops > 0
        {
            let base = self.runtime.lock().last_synced_manifest.clone();
            let merged = Manifest::merge(base.as_ref(), &local, &remote_manifest);
            let mut final_manifest = merged.manifest;
            let mut final_msg_id = pinned_message_id;

            if final_manifest.revision > remote_manifest.revision {
                final_msg_id = self.commit_and_pin_manifest(channel.chat_id, &final_manifest)?;
            } else {
                final_manifest.revision = remote_manifest.revision;
            }

            self.with_store(|store| {
                store
                    .metadata()
                    .hydrate_from_manifest(&final_manifest, Some(final_msg_id))?;
                Ok(())
            })?;
            self.runtime.lock().last_synced_manifest = Some(final_manifest.clone());

            return Ok(SyncReport {
                channel,
                manifest_revision: final_manifest.revision,
                manifest_message_id: Some(final_msg_id),
                recovered_from_history: false,
                recovered_managed_files: 0,
                recovered_inbox_files: 0,
                merge_conflicts: merged.conflicts,
            });
        }

        self.with_store(|store| {
            store
                .metadata()
                .hydrate_from_manifest(&remote_manifest, Some(pinned_message_id))?;
            Ok(())
        })?;
        self.runtime.lock().last_synced_manifest = Some(remote_manifest.clone());

        Ok(SyncReport {
            channel,
            manifest_revision: remote_manifest.revision,
            manifest_message_id: Some(pinned_message_id),
            recovered_from_history: false,
            recovered_managed_files: 0,
            recovered_inbox_files: 0,
            merge_conflicts: Vec::new(),
        })
    }

    fn recover_from_channel_history_at(
        &self,
        channel: DriveChannel,
        now_ms: i64,
    ) -> RemoteResult<SyncReport> {
        let history = self.fetch_full_channel_history(channel.chat_id)?;
        let channel_messages: Vec<ChannelMessage> =
            history.iter().map(td_message_to_channel_message).collect();
        let report = rebuild_manifest_from_history(&channel_messages, now_ms);

        let has_recovered_content =
            report.recovered_managed_files > 0 || report.recovered_inbox_files > 0;
        let pinned_msg_id = if has_recovered_content {
            Some(self.commit_and_pin_manifest(channel.chat_id, &report.manifest)?)
        } else {
            None
        };

        self.with_store(|store| {
            store
                .metadata()
                .hydrate_from_manifest(&report.manifest, pinned_msg_id)?;
            Ok(())
        })?;
        self.runtime.lock().last_synced_manifest = Some(report.manifest.clone());

        Ok(SyncReport {
            channel,
            manifest_revision: report.manifest.revision,
            manifest_message_id: pinned_msg_id,
            recovered_from_history: true,
            recovered_managed_files: report.recovered_managed_files,
            recovered_inbox_files: report.recovered_inbox_files,
            merge_conflicts: Vec::new(),
        })
    }

    fn fetch_full_channel_history(&self, chat_id: i64) -> RemoteResult<Vec<TdMessage>> {
        let page_size = self.config.history_page_size.max(1);
        let mut from_message_id = 0i64;
        let mut seen = HashSet::new();
        let mut all = Vec::new();

        let client = self.local_client()?;
        loop {
            let page = client.get_chat_history(chat_id, from_message_id, 0, page_size)?;
            if page.is_empty() {
                break;
            }

            let mut added_any = false;
            let mut next_from = from_message_id;
            for msg in page {
                next_from = msg.id;
                if seen.insert(msg.id) {
                    all.push(msg);
                    added_any = true;
                }
            }

            if !added_any || next_from == from_message_id {
                break;
            }
            from_message_id = next_from;
        }

        Ok(all)
    }

    fn decode_manifest_message(&self, msg: &TdMessage) -> Option<Manifest> {
        match &msg.content {
            TdMessageContent::Text(body) => Manifest::from_json(body).ok(),
            TdMessageContent::Document(doc) => {
                let local_path = if doc.file.local.is_downloading_completed
                    && let Some(path) = &doc.file.local.path
                    && path.is_file()
                {
                    path.clone()
                } else {
                    let downloaded = self
                        .local_client()
                        .ok()?
                        .download_file(DownloadOptions::full_sync(doc.file.id))
                        .ok()?;
                    downloaded.local.path?
                };
                let raw = std::fs::read_to_string(local_path).ok()?;
                Manifest::from_json(&raw).ok()
            }
            TdMessageContent::Other(_) => None,
        }
    }

    fn commit_and_pin_manifest(&self, chat_id: i64, manifest: &Manifest) -> RemoteResult<i64> {
        match self.commit_and_pin_manifest_inner(chat_id, manifest, true) {
            Ok(id) => Ok(id),
            Err(ManifestCommitError::FloodWait { retry_after_secs }) => Err(RemoteError::Server(
                TdError::FloodWait {
                    retry_after_secs,
                    message: format!("FLOOD_WAIT_{retry_after_secs}"),
                }
                .to_string(),
            )),
            Err(ManifestCommitError::Other(err)) => Err(err),
        }
    }

    fn commit_and_pin_manifest_inner(
        &self,
        chat_id: i64,
        manifest: &Manifest,
        allow_blocking_retry: bool,
    ) -> Result<i64, ManifestCommitError> {
        let client = self.local_client().map_err(ManifestCommitError::Other)?;
        let json = manifest
            .to_json()
            .map_err(|e| ManifestCommitError::Other(e.into()))?;
        let sent = if json.chars().count() <= MAX_TEXT_MANIFEST_CHARS {
            self.run_manifest_rpc(allow_blocking_retry, || {
                client.send_text_message(chat_id, &json, true)
            })?
        } else {
            let staging = self.next_staging_path("manifest.json");
            if let Some(parent) = staging.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| ManifestCommitError::Other(e.into()))?;
            }
            std::fs::write(&staging, json.as_bytes())
                .map_err(|e| ManifestCommitError::Other(e.into()))?;
            let req = UploadDocumentRequest::new(
                chat_id,
                &staging,
                json.len() as u64,
                format!("{MANIFEST_DOCUMENT_MARKER} rev={}", manifest.revision),
            );
            let res = self.run_manifest_rpc(allow_blocking_retry, || client.send_document(&req));
            let _ = std::fs::remove_file(&staging);
            res?
        };

        self.run_manifest_rpc(allow_blocking_retry, || {
            client.pin_chat_message(chat_id, sent.id, true)
        })?;
        Ok(sent.id)
    }

    fn run_manifest_rpc<T, F>(
        &self,
        allow_blocking_retry: bool,
        mut op: F,
    ) -> Result<T, ManifestCommitError>
    where
        F: FnMut() -> Result<T, TdError>,
    {
        if !allow_blocking_retry {
            return op().map_err(|err| ManifestCommitError::from_td(err, false));
        }
        self.retry_flood_wait(op)
            .map_err(ManifestCommitError::Other)
    }

    pub(crate) fn retry_flood_wait<T, F>(&self, mut op: F) -> RemoteResult<T>
    where
        F: FnMut() -> Result<T, TdError>,
    {
        let mut attempts = 0u32;
        loop {
            match op() {
                Ok(val) => return Ok(val),
                Err(TdError::FloodWait {
                    retry_after_secs,
                    message,
                }) => {
                    if attempts >= self.config.max_flood_wait_retries
                        || (self.config.sleep_on_flood_wait
                            && retry_after_secs > MAX_SYNC_FLOOD_WAIT_SLEEP_SECS)
                    {
                        return Err(RemoteError::Server(
                            TdError::FloodWait {
                                retry_after_secs,
                                message,
                            }
                            .to_string(),
                        ));
                    }
                    attempts += 1;
                    if self.config.sleep_on_flood_wait {
                        std::thread::sleep(Duration::from_secs(retry_after_secs.max(1)));
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
}

enum ManifestCommitError {
    FloodWait { retry_after_secs: u64 },
    Other(RemoteError),
}

impl ManifestCommitError {
    fn from_td(err: TdError, allow_blocking_retry: bool) -> Self {
        match err {
            TdError::FloodWait {
                retry_after_secs, ..
            } if !allow_blocking_retry => Self::FloodWait { retry_after_secs },
            other => Self::Other(other.into()),
        }
    }
}

pub(crate) fn document_file_id(doc: &crate::tg_ffi::TdDocument) -> String {
    if doc.file.remote.id.is_empty() {
        doc.file.id.to_string()
    } else {
        doc.file.remote.id.clone()
    }
}

pub(crate) fn cache_key_for_node(node: &crate::tg_store::DriveNode) -> Option<String> {
    if let Some(sha) = &node.sha256
        && !sha.is_empty()
    {
        return Some(sha.clone());
    }
    node.telegram_message_id.map(|id| format!("msg:{id}"))
}

fn is_manifest_document_caption(caption: Option<&str>) -> bool {
    caption.is_some_and(|c| c.contains(MANIFEST_DOCUMENT_MARKER))
}

fn td_message_to_channel_message(msg: &TdMessage) -> ChannelMessage {
    match &msg.content {
        TdMessageContent::Document(doc)
            if !is_manifest_document_caption(msg.caption.as_deref()) =>
        {
            ChannelMessage {
                message_id: msg.id,
                file_id: document_file_id(doc),
                file_name: (!doc.file_name.is_empty()).then(|| doc.file_name.clone()),
                file_size: if doc.file.size > 0 {
                    doc.file.size
                } else {
                    doc.file.expected_size
                },
                mime_type: (!doc.mime_type.is_empty()).then(|| doc.mime_type.clone()),
                date_ms: msg.date.saturating_mul(1_000),
                caption: msg.caption.clone(),
            }
        }
        TdMessageContent::Document(_) | TdMessageContent::Text(_) | TdMessageContent::Other(_) => {
            ChannelMessage {
                message_id: msg.id,
                file_id: String::new(),
                file_name: None,
                file_size: 0,
                mime_type: None,
                date_ms: msg.date.saturating_mul(1_000),
                caption: msg.caption.clone(),
            }
        }
    }
}
