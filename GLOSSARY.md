# ARC Drive

A personal desktop cloud drive (built on the Arke workspace) where each user stores files and folder hierarchies inside their own Telegram account and accesses them across devices.

## Language

**Drive Channel**:
A dedicated private Telegram channel (`ARC Drive`) owned by one user that stores all of their uploaded files and folder structure.
_Avoid_: Saved Messages, Secret Chat, shared channel

**Manifest**:
The central pinned record in a Drive Channel that describes the full folder hierarchy, File References, Trash entries, and file metadata.
_Avoid_: index folder, directory file

**Caption Metadata**:
The folder-path and identity metadata attached to each uploaded file's message in the Drive Channel so the full Manifest can be reconstructed if the pinned Manifest is lost.
_Avoid_: file tag, message note

**Inbox**:
The virtual folder that surfaces files added directly to the Drive Channel outside ARC Drive without Caption Metadata.
_Avoid_: unsorted folder, channel dump

**File Reference**:
A path entry (active or in Trash) pointing to a stored Telegram message, counted across the Manifest so a message is only deleted from Telegram when zero references remain.
_Avoid_: duplicate file, message link

**Metadata Cache**:
The device-local offline copy of a user's folder structure and searchable file metadata that allows browsing and searching without an active connection.
_Avoid_: local storage, raw cache

**Content Cache**:
The size-bounded local disk cache of downloaded file contents and thumbnails kept for fast previews, offline viewing, and live editing of opened files.
_Avoid_: metadata cache, temp folder

**Upload Queue**:
The durable set of new uploads and edited file save-backs waiting to reach the Drive Channel that automatically retry and resume across disconnects and restarts.
_Avoid_: transfer list

**Trash**:
The virtual holding area inside the Manifest for soft-deleted files and folders that can be restored until permanently emptied.
_Avoid_: Windows Recycle Bin, deleted messages
