//! Typed TDLib JSON protocol models for ARC Drive v1.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::tg_ffi::error::{TdError, TdResult, max_file_size};

/// Default title of the dedicated private Drive Channel (ADR-0001).
pub const DRIVE_CHANNEL_TITLE: &str = "ARC Drive";

/// Signature tag embedded in the Drive Channel description for discovery across devices (ADR-0001).
pub const DRIVE_CHANNEL_SIGNATURE: &str = "[arc-drive:v1]";

/// Default description set when auto-creating a new Drive Channel.
pub const DEFAULT_DRIVE_CHANNEL_DESCRIPTION: &str =
    "ARC Drive personal cloud storage [arc-drive:v1]";

/// Parameters passed to TDLib's `setTdlibParameters`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors TDLib setTdlibParameters JSON schema fields directly"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdlibParameters {
    /// Telegram API ID obtained from my.telegram.org.
    pub api_id: i32,
    /// Telegram API hash obtained from my.telegram.org.
    pub api_hash: String,
    /// Per-account TDLib database directory.
    pub database_directory: PathBuf,
    /// Optional per-account TDLib downloaded-files directory.
    pub files_directory: Option<PathBuf>,
    /// Connect to Telegram test data centers when `true`.
    pub use_test_dc: bool,
    /// Enable TDLib's local file database.
    pub use_file_database: bool,
    /// Enable TDLib's local chat info database.
    pub use_chat_info_database: bool,
    /// Enable TDLib's local message database.
    pub use_message_database: bool,
    /// Enable Secret Chats (disabled by default per ADR-0001).
    pub use_secret_chats: bool,
    /// IETF language code (e.g. `"en"`).
    pub system_language_code: String,
    /// Device model reported to Telegram active sessions.
    pub device_model: String,
    /// Application version reported to Telegram active sessions.
    pub application_version: String,
}

impl TdlibParameters {
    /// Creates standard ARC Drive parameters for a per-account database directory.
    pub fn new(
        api_id: i32,
        api_hash: impl Into<String>,
        database_directory: impl Into<PathBuf>,
    ) -> Self {
        let db_dir = database_directory.into();
        let files_dir = db_dir.join("files");
        Self {
            api_id,
            api_hash: api_hash.into(),
            database_directory: db_dir,
            files_directory: Some(files_dir),
            use_test_dc: false,
            use_file_database: true,
            use_chat_info_database: true,
            use_message_database: true,
            use_secret_chats: false,
            system_language_code: "en".to_owned(),
            device_model: "ARC Drive Desktop".to_owned(),
            application_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Current state of TDLib's authorization state machine (`AuthorizationState`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthState {
    /// Waiting for `setTdlibParameters`.
    WaitTdlibParameters,
    /// Waiting for phone number (`setAuthenticationPhoneNumber`) or QR request
    /// (`requestQrCodeAuthentication`).
    WaitPhoneNumber,
    /// Waiting for the OTP verification code (`checkAuthenticationCode`).
    WaitCode {
        /// Optional TDLib delivery mechanism name (e.g. `authenticationCodeTypeTelegramMessage`).
        code_type: Option<String>,
    },
    /// Waiting for QR code confirmation on an already logged-in Telegram device.
    WaitOtherDeviceConfirmation {
        /// `tg://login?token=...` URI to render as a QR code.
        link: String,
    },
    /// Waiting for the 2FA cloud password (`checkAuthenticationPassword`).
    WaitPassword {
        /// User-configured password hint (may be empty).
        password_hint: String,
        /// Whether a recovery email is configured on the account.
        has_recovery_email_address: bool,
    },
    /// Waiting for new-account registration (rare for existing users).
    WaitRegistration,
    /// Authorization succeeded; regular TDLib API calls are allowed.
    Ready,
    /// Logout is in progress.
    LoggingOut,
    /// TDLib instance is closing.
    Closing,
    /// TDLib instance is closed and must be recreated to authenticate again.
    Closed,
    /// Any unrecognized TDLib `AuthorizationState` `@type`.
    Unknown(String),
}

impl AuthState {
    /// Parses a TDLib `AuthorizationState` JSON object.
    pub fn from_td_json(value: &Value) -> TdResult<Self> {
        let kind = value.get("@type").and_then(Value::as_str).ok_or_else(|| {
            TdError::UnexpectedResponse {
                expected: "AuthorizationState",
                actual: value.to_string(),
            }
        })?;

        let state = match kind {
            "authorizationStateWaitTdlibParameters" => Self::WaitTdlibParameters,
            "authorizationStateWaitPhoneNumber" => Self::WaitPhoneNumber,
            "authorizationStateWaitCode" => {
                let code_type = value
                    .get("code_info")
                    .and_then(|ci| ci.get("type"))
                    .and_then(|t| t.get("@type"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Self::WaitCode { code_type }
            }
            "authorizationStateWaitOtherDeviceConfirmation" => {
                let link = value
                    .get("link")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                Self::WaitOtherDeviceConfirmation { link }
            }
            "authorizationStateWaitPassword" => {
                let password_hint = value
                    .get("password_hint")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let has_recovery_email_address = value
                    .get("has_recovery_email_address")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Self::WaitPassword {
                    password_hint,
                    has_recovery_email_address,
                }
            }
            "authorizationStateWaitRegistration" => Self::WaitRegistration,
            "authorizationStateReady" => Self::Ready,
            "authorizationStateLoggingOut" => Self::LoggingOut,
            "authorizationStateClosing" => Self::Closing,
            "authorizationStateClosed" => Self::Closed,
            other => Self::Unknown(other.to_owned()),
        };

        Ok(state)
    }
}

/// Authenticated Telegram user profile returned by `getMe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    /// Unique Telegram user ID.
    pub id: i64,
    /// User's first name.
    pub first_name: String,
    /// User's last name (may be empty).
    pub last_name: String,
    /// Primary active username without leading `@`, if any.
    pub username: Option<String>,
    /// Phone number associated with the account, if present.
    pub phone_number: Option<String>,
    /// Whether the user has an active Telegram Premium subscription (4 GB vs 2 GB file limit).
    pub is_premium: bool,
}

impl UserProfile {
    /// Parses a TDLib `user` JSON object.
    pub fn from_td_json(value: &Value) -> TdResult<Self> {
        let kind = value.get("@type").and_then(Value::as_str).unwrap_or("");
        if kind != "user" {
            return Err(TdError::UnexpectedResponse {
                expected: "user",
                actual: kind.to_owned(),
            });
        }

        let id =
            value
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| TdError::UnexpectedResponse {
                    expected: "user.id",
                    actual: value.to_string(),
                })?;
        let first_name = value
            .get("first_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let last_name = value
            .get("last_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        // Modern TDLib exposes `usernames.active_usernames`, while older builds used `username`.
        let username = value
            .get("usernames")
            .and_then(|u| u.get("active_usernames"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                value
                    .get("username")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_owned);

        let phone_number = value
            .get("phone_number")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let is_premium = value
            .get("is_premium")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Self {
            id,
            first_name,
            last_name,
            username,
            phone_number,
            is_premium,
        })
    }

    /// Returns Telegram's native single-file upload size limit in bytes for this user (ADR-0003).
    pub const fn max_file_size(&self) -> u64 {
        max_file_size(self.is_premium)
    }
}

/// Discovered or newly created private Drive Channel (`ARC Drive`, ADR-0001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveChannel {
    /// TDLib chat ID for sending, pinning, reading history, and deleting messages.
    pub chat_id: i64,
    /// Underlying TDLib supergroup/channel ID.
    pub supergroup_id: i64,
    /// Channel title (typically `"ARC Drive"`).
    pub title: String,
    /// Channel description containing [`DRIVE_CHANNEL_SIGNATURE`].
    pub description: String,
}

impl DriveChannel {
    /// Returns `true` if the channel description carries the `[arc-drive:v1]` signature.
    pub fn has_signature(&self) -> bool {
        self.description.contains(DRIVE_CHANNEL_SIGNATURE)
    }
}

/// Local download state of a TDLib `file` (`localFile`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TdLocalFile {
    /// Local path on disk once downloaded (or when pointing to a local upload source).
    pub path: Option<PathBuf>,
    /// Whether TDLib is currently downloading this file.
    pub is_downloading_active: bool,
    /// Whether the file has finished downloading locally.
    pub is_downloading_completed: bool,
    /// Number of bytes downloaded locally.
    pub downloaded_size: u64,
}

/// Remote upload state of a TDLib `file` (`remoteFile`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TdRemoteFile {
    /// Persistent remote file identifier.
    pub id: String,
    /// Stable unique remote identifier across clients/sessions.
    pub unique_id: String,
    /// Whether TDLib is currently uploading this file.
    pub is_uploading_active: bool,
    /// Whether the file has finished uploading to Telegram.
    pub is_uploading_completed: bool,
    /// Number of bytes uploaded so far.
    pub uploaded_size: u64,
}

/// Metadata and local/remote transfer state of a TDLib `file` object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdFile {
    /// Local TDLib file ID (valid within the current TDLib database).
    pub id: i32,
    /// Exact file size in bytes (0 if unknown).
    pub size: u64,
    /// Approximate expected size in bytes.
    pub expected_size: u64,
    /// Local disk / download state.
    pub local: TdLocalFile,
    /// Remote Telegram / upload state.
    pub remote: TdRemoteFile,
}

impl TdFile {
    /// Parses a TDLib `file` JSON object.
    pub fn from_td_json(value: &Value) -> TdResult<Self> {
        let kind = value.get("@type").and_then(Value::as_str).unwrap_or("");
        if kind != "file" {
            return Err(TdError::UnexpectedResponse {
                expected: "file",
                actual: kind.to_owned(),
            });
        }

        let id_i64 =
            value
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| TdError::UnexpectedResponse {
                    expected: "file.id",
                    actual: value.to_string(),
                })?;
        let id = i32::try_from(id_i64).map_err(|err| TdError::UnexpectedResponse {
            expected: "file.id (i32)",
            actual: format!("{id_i64} ({err})"),
        })?;

        let size = json_u64(value.get("size"));
        let expected_size = json_u64(value.get("expected_size"));

        let local_val = value.get("local");
        let local = TdLocalFile {
            path: local_val
                .and_then(|l| l.get("path"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            is_downloading_active: local_val
                .and_then(|l| l.get("is_downloading_active"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            is_downloading_completed: local_val
                .and_then(|l| l.get("is_downloading_completed"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            downloaded_size: json_u64(local_val.and_then(|l| l.get("downloaded_size"))),
        };

        let remote_val = value.get("remote");
        let remote = TdRemoteFile {
            id: remote_val
                .and_then(|r| r.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            unique_id: remote_val
                .and_then(|r| r.get("unique_id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            is_uploading_active: remote_val
                .and_then(|r| r.get("is_uploading_active"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            is_uploading_completed: remote_val
                .and_then(|r| r.get("is_uploading_completed"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            uploaded_size: json_u64(remote_val.and_then(|r| r.get("uploaded_size"))),
        };

        Ok(Self {
            id,
            size,
            expected_size,
            local,
            remote,
        })
    }
}

/// Lossless Telegram document payload inside a `messageDocument` (ADR-0003).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdDocument {
    /// Original filename reported by Telegram.
    pub file_name: String,
    /// MIME type reported by Telegram.
    pub mime_type: String,
    /// Underlying TDLib file descriptor.
    pub file: TdFile,
    /// Optional preview thumbnail file generated by Telegram (for images/videos/PDFs).
    pub thumbnail_file: Option<Box<TdFile>>,
}

impl TdDocument {
    /// Parses a TDLib `document` JSON object.
    pub fn from_td_json(value: &Value) -> TdResult<Self> {
        let file_name = value
            .get("file_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mime_type = value
            .get("mime_type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let doc_file = value
            .get("document")
            .ok_or_else(|| TdError::UnexpectedResponse {
                expected: "document.document (file)",
                actual: value.to_string(),
            })?;
        let file = TdFile::from_td_json(doc_file)?;
        let thumbnail_file = value
            .get("thumbnail")
            .and_then(|t| t.get("file"))
            .and_then(|f| TdFile::from_td_json(f).ok())
            .map(Box::new);
        Ok(Self {
            file_name,
            mime_type,
            file,
            thumbnail_file,
        })
    }
}

/// Parsed content of a Telegram channel message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TdMessageContent {
    /// A lossless document upload (`messageDocument`).
    Document(TdDocument),
    /// A plain text message (`messageText`, e.g. Manifest record).
    Text(String),
    /// Any other TDLib `MessageContent` variant (surfaces in `/Inbox` if unmanaged).
    Other(String),
}

/// A message retrieved from or sent to the Drive Channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdMessage {
    /// Telegram message ID within `chat_id`.
    pub id: i64,
    /// Drive Channel chat ID.
    pub chat_id: i64,
    /// Unix timestamp (seconds) when the message was sent.
    pub date: i64,
    /// Caption text attached to document/media messages (used for Caption Metadata per ADR-0001).
    pub caption: Option<String>,
    /// Typed message payload.
    pub content: TdMessageContent,
}

impl TdMessage {
    /// Parses a TDLib `message` JSON object.
    pub fn from_td_json(value: &Value) -> TdResult<Self> {
        let kind = value.get("@type").and_then(Value::as_str).unwrap_or("");
        if kind != "message" {
            return Err(TdError::UnexpectedResponse {
                expected: "message",
                actual: kind.to_owned(),
            });
        }

        let id =
            value
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| TdError::UnexpectedResponse {
                    expected: "message.id",
                    actual: value.to_string(),
                })?;
        let chat_id = value.get("chat_id").and_then(Value::as_i64).unwrap_or(0);
        let date = value.get("date").and_then(Value::as_i64).unwrap_or(0);

        let content_val = value.get("content");
        let content_type = content_val
            .and_then(|c| c.get("@type"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");

        let caption = content_val
            .and_then(|c| c.get("caption"))
            .and_then(|cap| cap.get("text"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let content = match content_type {
            "messageDocument" => {
                let doc_val = content_val.and_then(|c| c.get("document")).ok_or_else(|| {
                    TdError::UnexpectedResponse {
                        expected: "messageDocument.document",
                        actual: value.to_string(),
                    }
                })?;
                TdMessageContent::Document(TdDocument::from_td_json(doc_val)?)
            }
            "messageText" => {
                let text = content_val
                    .and_then(|c| c.get("text"))
                    .and_then(|t| t.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                TdMessageContent::Text(text)
            }
            other => TdMessageContent::Other(other.to_owned()),
        };

        Ok(Self {
            id,
            chat_id,
            date,
            caption,
            content,
        })
    }

    /// Returns the attached [`TdDocument`] if this message is a `messageDocument`.
    pub const fn document(&self) -> Option<&TdDocument> {
        match &self.content {
            TdMessageContent::Document(doc) => Some(doc),
            TdMessageContent::Text(_) | TdMessageContent::Other(_) => None,
        }
    }

    /// Returns the text body if this message is a `messageText`.
    pub fn text(&self) -> Option<&str> {
        match &self.content {
            TdMessageContent::Text(text) => Some(text.as_str()),
            TdMessageContent::Document(_) | TdMessageContent::Other(_) => None,
        }
    }
}

/// Request parameters for uploading a lossless document to the Drive Channel (ADR-0003).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadDocumentRequest {
    /// Target Drive Channel chat ID.
    pub chat_id: i64,
    /// Local path of the file to upload (`inputFileLocal`).
    pub local_path: PathBuf,
    /// Size of the local file in bytes, checked against Telegram's 2 GB / 4 GB limit before send.
    pub file_size: u64,
    /// Caption string (typically structured Caption Metadata per ADR-0001).
    pub caption: String,
    /// Whether to suppress Telegram notifications for the channel post.
    pub disable_notification: bool,
}

impl UploadDocumentRequest {
    /// Creates a silent lossless document upload request.
    pub fn new(
        chat_id: i64,
        local_path: impl Into<PathBuf>,
        file_size: u64,
        caption: impl Into<String>,
    ) -> Self {
        Self {
            chat_id,
            local_path: local_path.into(),
            file_size,
            caption: caption.into(),
            disable_notification: true,
        }
    }
}

/// Options for TDLib's `downloadFile`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadOptions {
    /// Local TDLib file ID to download.
    pub file_id: i32,
    /// Download priority (`1..=32`, higher is more urgent).
    pub priority: i32,
    /// Starting byte offset (`0` for the start of the file).
    pub offset: i64,
    /// Byte count to download (`0` downloads the entire file).
    pub limit: i64,
    /// When `true`, TDLib waits until the requested range finishes downloading before returning.
    pub synchronous: bool,
}

impl DownloadOptions {
    /// Creates default full-file synchronous download options for `file_id`.
    pub const fn full_sync(file_id: i32) -> Self {
        Self {
            file_id,
            priority: 16,
            offset: 0,
            limit: 0,
            synchronous: true,
        }
    }
}

fn json_u64(val: Option<&Value>) -> u64 {
    val.and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
    })
    .unwrap_or(0)
}
