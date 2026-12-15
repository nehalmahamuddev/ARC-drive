# Dedicated per-user Private Channel with Pinned Manifest and Caption Recovery

---
status: accepted
---

We store both a user's files and their folder hierarchy inside a single dedicated private Telegram channel (`ARC Drive` — the **Drive Channel**) created automatically in their own account. Fast cross-device sync uses a pinned **Manifest** message (committed with batching/throttling to avoid Telegram `FLOOD_WAIT` limits), while every uploaded file message carries **Caption Metadata** as a full recovery fallback; unmanaged files posted directly into the channel from Telegram clients surface in a virtual `/Inbox` folder.

## Considered Options

- **Saved Messages (for everything or split with a separate Metadata Channel)**: Rejected because drive files clutter the user's personal notes and forwarded messages, and scanning unmanaged files would mix personal Saved Messages into `/Inbox`.
- **Secret Chat**: Rejected because Telegram Secret Chats are device-local and do not sync across desktops.
- **External metadata server**: Rejected to keep the app serverless and ensure every user owns 100% of their data inside their own Telegram account.
- **Pinned Manifest only (no caption metadata)**: Rejected because accidentally deleting or unpinning the Manifest message from a Telegram client would permanently destroy the folder hierarchy.

## Consequences

- Logging into a new desktop locates the `ARC Drive` channel and downloads the pinned Manifest for near-instant hydration.
- Local SQLite updates immediately on every change while pinned Manifest commits to Telegram are batched/throttled (and flushed on batch completion or app exit) to stay within Telegram rate limits.
- If the pinned Manifest is deleted or corrupted, ARC Drive scans the Drive Channel history and rebuilds all non-empty folders and files from Caption Metadata (empty folders exist only in the Manifest).
- Files manually deleted from the channel outside ARC Drive show a clear error with a cleanup action to reconcile broken Manifest entries.
