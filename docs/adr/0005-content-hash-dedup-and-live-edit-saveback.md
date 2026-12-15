# Content-Hash Deduplication, Reference Counting, and Live Edit Save-Back

---
status: accepted
---

Before uploading a file, ARC Drive checks its SHA-256 content hash against existing entries in the **Manifest** / **Metadata Cache** and skips network upload by creating a new **File Reference** to the existing Telegram message when an identical file is already stored. All message deletions (Empty Trash, permanent delete, and live-edit replacement) enforce reference counting across both active folders and **Trash** so a Telegram message is only deleted when its reference count reaches zero. Opened files in the **Content Cache** are writable and watched: after a 2–3 second debounce and file-unlock check, edits enter the durable **Upload Queue**, upload as a new Telegram message, update the Manifest, and delete the superseded message only if unreferenced.

## Considered Options

- **1:1 file-to-message upload without deduplication**: Rejected because copying or re-uploading identical files wastes bandwidth and clutters the Drive Channel.
- **Read-only local open (no save-back)**: Rejected because desktop file explorer users expect editing an opened document and pressing Ctrl+S to persist changes back to their cloud drive.

## Consequences

- Duplicate uploads finish nearly instantaneously with zero extra Telegram storage.
- Permanent deletes and live-edit save-backs must always consult the reference count across active and Trash entries before calling TDLib's delete-message API.
- If the pinned Manifest is ever lost and rebuilt purely from Caption Metadata, only the primary message's path is recovered (deduplicated extra paths live solely in the Manifest to avoid noisy duplicate messages in the channel).
