# Local SQLite Database for Offline Metadata Cache, Search Index, and Upload Queue

---
status: accepted
---

We maintain a per-account local SQLite database to store the **Metadata Cache** for offline browsing, an FTS5 local search index (automatically built and synced on login across devices), and the durable **Upload Queue** (for automatic retry/resume across disconnects and app restarts), rather than reusing Arke's local-disk `arke-indexd` service or in-memory state.

## Considered Options

- **Reuse `arke-indexd` (NTFS MFT / USN journal / fanotify)**: Rejected because `arke-indexd` is built around OS-level local filesystem journals and cannot index virtual remote paths or Telegram metadata.
- **In-memory Manifest + in-memory `op_queue.rs` only**: Rejected because browsing and searching offline would not work reliably, and pending uploads would be lost on app close or restart.

## Consequences

- Users can browse folders, search by metadata (name, path, type, size, date), open cached files, and queue new uploads while offline.
- Structural mutations (create folder, rename, move, delete) require an online connection in v1 to avoid complex multi-device offline merge conflicts.
- Downloaded file contents and thumbnails live outside SQLite in a separate size-bounded LRU **Content Cache** (default 2 GB, configurable).
