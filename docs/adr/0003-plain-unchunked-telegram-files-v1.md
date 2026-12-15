# Plain, Unchunked, Lossless Telegram Document Uploads in v1

---
status: accepted
---

In v1, ARC Drive uploads all files—including photos and videos—as plain (unencrypted), unchunked Telegram documents (`inputMessageDocument`) to preserve 100% original bytes and EXIF metadata without Telegram media compression, enforcing Telegram's native per-file size limit (2 GB standard, 4 GB Telegram Premium) and rejecting larger files with a clear error.

## Considered Options

- **Telegram media types (`inputMessagePhoto` / `inputMessageVideo`)**: Rejected because Telegram recompresses photos and videos and strips EXIF metadata, violating lossless cloud drive expectations.
- **Client-side E2EE before upload**: Rejected for v1 because users should be able to view and download their files directly in Telegram's mobile and desktop apps; optional E2EE can be introduced later.
- **Automatic multi-part chunking for >2 GB / >4 GB files**: Rejected for v1 to avoid partial-upload corruption complexity, multi-message assembly overhead, and breaking direct access in Telegram clients.

## Consequences

- Every file uploaded through ARC Drive keeps bit-for-bit fidelity and remains directly accessible in Telegram clients.
- Changing to chunked or encrypted storage in a future version will require versioned Manifest entries so v1 plain documents remain readable alongside v2 formats.
