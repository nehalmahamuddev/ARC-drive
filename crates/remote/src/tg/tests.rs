use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::error::RemoteError;
use crate::tg::{TelegramDrive, TelegramDriveConfig};
use crate::tg_ffi::{
    AuthState, MockTdJson, PREMIUM_MAX_FILE_SIZE, STANDARD_MAX_FILE_SIZE, TdClientConfig,
    TdJsonTransport,
};
use crate::tg_store::{CollisionPolicy, EnqueueUpload};

fn test_client_config() -> TdClientConfig {
    TdClientConfig {
        request_timeout: Duration::from_millis(200),
        receive_poll_secs: 0.01,
    }
}

fn test_drive(mock: &Arc<MockTdJson>, account_dir: &Path) -> TelegramDrive {
    let mut cfg = TelegramDriveConfig::new(account_dir);
    cfg.sleep_on_flood_wait = false;
    TelegramDrive::with_transport(
        Arc::clone(mock) as Arc<dyn TdJsonTransport>,
        test_client_config(),
        cfg,
    )
    .unwrap()
}

fn user_json(id: i64, first_name: &str, username: &str, is_premium: bool) -> Value {
    json!({
        "@type": "user",
        "id": id,
        "first_name": first_name,
        "last_name": "",
        "usernames": { "active_usernames": [username] },
        "phone_number": "+15551234567",
        "is_premium": is_premium,
    })
}

/// A drive already signed in (`AuthState::Ready`), as every online operation needs.
fn signed_in_drive(mock: &Arc<MockTdJson>, account_dir: &Path) -> TelegramDrive {
    let drive = test_drive(mock, account_dir);
    mock.push_update(json!({
        "@type": "updateAuthorizationState",
        "authorization_state": { "@type": "authorizationStateReady" }
    }));
    mock.push_response("getMe", user_json(1, "Test", "test", false));
    assert_eq!(drive.poll_auth_state(0.01).unwrap(), AuthState::Ready);
    drive
}

#[test]
fn auth_phone_otp_2fa_and_premium_size_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = test_drive(&mock, &tmp.path().join("acct_phone"));

    assert_eq!(drive.max_file_size(), STANDARD_MAX_FILE_SIZE);

    mock.push_response("setTdlibParameters", json!({ "@type": "ok" }));
    mock.push_response(
        "getAuthorizationState",
        json!({ "@type": "authorizationStateWaitPhoneNumber" }),
    );
    assert_eq!(drive.init_tdlib().unwrap(), AuthState::WaitPhoneNumber);

    mock.push_response("setAuthenticationPhoneNumber", json!({ "@type": "ok" }));
    mock.push_response(
        "getAuthorizationState",
        json!({
            "@type": "authorizationStateWaitCode",
            "code_info": { "type": { "@type": "authenticationCodeTypeTelegramMessage" } }
        }),
    );
    assert_eq!(
        drive.submit_phone_number("+15551234567").unwrap(),
        AuthState::WaitCode {
            code_type: Some("authenticationCodeTypeTelegramMessage".to_owned()),
        }
    );

    mock.push_response("checkAuthenticationCode", json!({ "@type": "ok" }));
    mock.push_response(
        "getAuthorizationState",
        json!({
            "@type": "authorizationStateWaitPassword",
            "password_hint": "pet name",
            "has_recovery_email_address": true,
        }),
    );
    assert_eq!(
        drive.submit_auth_code("12345").unwrap(),
        AuthState::WaitPassword {
            password_hint: "pet name".to_owned(),
            has_recovery_email_address: true,
        }
    );

    mock.push_response("checkAuthenticationPassword", json!({ "@type": "ok" }));
    mock.push_response(
        "getAuthorizationState",
        json!({ "@type": "authorizationStateReady" }),
    );
    mock.push_response("getMe", user_json(42, "Alice", "alice", true));

    assert_eq!(
        drive.submit_2fa_password("secret-2fa").unwrap(),
        AuthState::Ready
    );
    let profile = drive.user_profile().unwrap();
    assert_eq!(profile.id, 42);
    assert!(profile.is_premium);
    assert_eq!(drive.max_file_size(), PREMIUM_MAX_FILE_SIZE);
}

#[test]
fn auth_qr_login_polls_to_ready_and_loads_standard_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = test_drive(&mock, &tmp.path().join("acct_qr"));

    mock.push_response("requestQrCodeAuthentication", json!({ "@type": "ok" }));
    mock.push_update(json!({
        "@type": "updateAuthorizationState",
        "authorization_state": {
            "@type": "authorizationStateWaitOtherDeviceConfirmation",
            "link": "tg://login?token=abc123"
        }
    }));

    let link = drive.request_qr_login().unwrap();
    assert_eq!(link, "tg://login?token=abc123");

    mock.push_update(json!({
        "@type": "updateAuthorizationState",
        "authorization_state": { "@type": "authorizationStateReady" }
    }));
    mock.push_response("getMe", user_json(7, "Bob", "bob", false));

    assert_eq!(drive.poll_auth_state(0.01).unwrap(), AuthState::Ready);
    assert_eq!(drive.max_file_size(), STANDARD_MAX_FILE_SIZE);
    assert_eq!(
        drive.user_profile().unwrap().username.as_deref(),
        Some("bob")
    );
}

#[test]
fn logout_checks_pending_uploads_and_wipes_account_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let acct_dir = tmp.path().join("acct_logout");
    let local_src = tmp.path().join("queued.txt");
    std::fs::write(&local_src, b"pending upload bytes").unwrap();

    let mock = Arc::new(MockTdJson::new());
    let drive = test_drive(&mock, &acct_dir);

    // Put a file in the durable Upload Queue and create a dummy tdlib subfolder file.
    let tdlib_marker = acct_dir.join("tdlib").join("td.binlog");
    std::fs::create_dir_all(tdlib_marker.parent().unwrap()).unwrap();
    std::fs::write(&tdlib_marker, b"session").unwrap();

    drive
        .with_store(|store| {
            store.upload_queue().enqueue(
                EnqueueUpload {
                    local_source_path: local_src,
                    target_drive_path: "/Docs/queued.txt".to_owned(),
                    collision_policy: CollisionPolicy::Replace,
                    is_live_edit: false,
                },
                1_000,
            )?;
            Ok(())
        })
        .unwrap();

    assert_eq!(drive.pending_uploads_count().unwrap(), 1);

    // Non-forced logout refuses while uploads are pending and leaves data intact.
    let refused = drive.logout(false).unwrap_err();
    assert!(
        refused.to_string().contains("1 pending upload"),
        "unexpected error: {refused}"
    );
    assert!(acct_dir.exists());

    // Forced logout calls TDLib logOut and wipes the entire account directory cleanly.
    mock.push_response("logOut", json!({ "@type": "ok" }));
    mock.push_update(json!({
        "@type": "updateAuthorizationState",
        "authorization_state": { "@type": "authorizationStateClosed" }
    }));
    let summary = drive.logout(true).unwrap();
    assert_eq!(summary.pending_uploads_discarded, 1);
    assert!(summary.tdlib_logged_out);
    assert!(!acct_dir.exists());

    // Subsequent store operations report NeedsLogin.
    assert!(matches!(
        drive.pending_uploads_count(),
        Err(RemoteError::NeedsLogin)
    ));
}

fn channel_chat_json(chat_id: i64, supergroup_id: i64, title: &str) -> Value {
    json!({
        "@type": "chat",
        "id": chat_id,
        "title": title,
        "type": {
            "@type": "chatTypeSupergroup",
            "supergroup_id": supergroup_id,
            "is_channel": true,
        }
    })
}

fn text_message_json(id: i64, chat_id: i64, date: i64, text: &str) -> Value {
    json!({
        "@type": "message",
        "id": id,
        "chat_id": chat_id,
        "date": date,
        "content": {
            "@type": "messageText",
            "text": { "text": text }
        }
    })
}

fn doc_message_json(
    id: i64,
    chat_id: i64,
    date: i64,
    file_id: i32,
    remote_id: &str,
    file_name: &str,
    size: u64,
    caption: &str,
) -> Value {
    json!({
        "@type": "message",
        "id": id,
        "chat_id": chat_id,
        "date": date,
        "content": {
            "@type": "messageDocument",
            "caption": { "text": caption },
            "document": {
                "@type": "document",
                "file_name": file_name,
                "mime_type": "application/octet-stream",
                "document": {
                    "@type": "file",
                    "id": file_id,
                    "size": size,
                    "expected_size": size,
                    "local": {
                        "path": "",
                        "is_downloading_active": false,
                        "is_downloading_completed": false,
                        "downloaded_size": 0
                    },
                    "remote": {
                        "id": remote_id,
                        "unique_id": format!("u_{remote_id}"),
                        "is_uploading_active": false,
                        "is_uploading_completed": true,
                        "uploaded_size": size
                    }
                }
            }
        }
    })
}

#[test]
fn sync_creates_drive_channel_and_second_device_hydrates_from_pinned_manifest() {
    use crate::tg_store::{FileReference, FolderEntry, Manifest};

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_hydrate"));

    // No existing channel in getChats -> auto-creates private ARC Drive channel.
    mock.push_response("getChats", json!({ "@type": "chats", "chat_ids": [] }));
    mock.push_response(
        "createNewSupergroupChat",
        channel_chat_json(-100900, 900, "ARC Drive"),
    );

    let mut manifest = Manifest::empty(20_000);
    manifest.revision = 4;
    manifest
        .folders
        .push(FolderEntry::new("/Archive", 10_000, 10_000).unwrap());
    manifest.files.push(
        FileReference::new(
            "/Docs/handbook.pdf",
            8192,
            20_000,
            Some("a".repeat(64)),
            501,
            "rem_501",
            Some("application/pdf".to_owned()),
        )
        .unwrap(),
    );

    mock.push_response(
        "getChatPinnedMessage",
        text_message_json(777, -100900, 20, &manifest.to_json().unwrap()),
    );

    let report = drive.sync_at(21_000).unwrap();
    assert_eq!(report.channel.chat_id, -100900);
    assert_eq!(report.manifest_revision, 4);
    assert_eq!(report.manifest_message_id, Some(777));
    assert!(!report.recovered_from_history);

    // Fast path must NOT scan channel history.
    assert!(
        !mock
            .sent_requests()
            .iter()
            .any(|(_, req)| req.get("@type").and_then(Value::as_str) == Some("getChatHistory"))
    );

    drive
        .with_store(|store| {
            assert!(store.metadata().stat("/Archive")?.is_some());
            let file = store.metadata().stat("/Docs/handbook.pdf")?.unwrap();
            assert_eq!(file.telegram_message_id, Some(501));
            assert_eq!(file.size, 8192);
            Ok(())
        })
        .unwrap();
}

#[test]
fn sync_falls_back_to_caption_recovery_and_inbox_when_pin_missing_or_corrupt() {
    use crate::tg_store::{CaptionMetadata, encode_caption};

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_recover"));

    // Existing Drive Channel discovered via [arc-drive:v1] signature.
    mock.push_response(
        "getChats",
        json!({ "@type": "chats", "chat_ids": [-100555] }),
    );
    mock.push_response("getChat", channel_chat_json(-100555, 555, "ARC Drive"));
    mock.push_response(
        "getSupergroupFullInfo",
        json!({
            "@type": "supergroupFullInfo",
            "description": "ARC Drive personal cloud storage [arc-drive:v1]"
        }),
    );

    // Corrupted pinned Manifest triggers automatic history rebuild.
    mock.push_response(
        "getChatPinnedMessage",
        text_message_json(90, -100555, 100, "{corrupted-json"),
    );

    let cap = encode_caption(&CaptionMetadata {
        path: "/Work/spec.md".to_owned(),
        size: Some(512),
        modified_at: Some(150_000),
        sha256: Some("b".repeat(64)),
        mime_type: Some("text/markdown".to_owned()),
    })
    .unwrap();

    // Two pages of history followed by empty terminator.
    mock.push_response(
        "getChatHistory",
        json!({
            "@type": "messages",
            "messages": [
                doc_message_json(202, -100555, 200, 2, "rem_202", "phone_pic.jpg", 1234, "from mobile"),
                doc_message_json(201, -100555, 150, 1, "rem_201", "spec.md", 512, &cap),
            ]
        }),
    );
    mock.push_response(
        "getChatHistory",
        json!({ "@type": "messages", "messages": [] }),
    );

    // Rebuilt Manifest is sent & pinned.
    mock.push_response("sendMessage", text_message_json(300, -100555, 300, "{}"));
    mock.push_response("pinChatMessage", json!({ "@type": "ok" }));

    let report = drive.sync_at(300_000).unwrap();
    assert!(report.recovered_from_history);
    assert_eq!(report.recovered_managed_files, 1);
    assert_eq!(report.recovered_inbox_files, 1);
    assert_eq!(report.manifest_message_id, Some(300));

    drive
        .with_store(|store| {
            let spec = store.metadata().stat("/Work/spec.md")?.unwrap();
            assert_eq!(spec.telegram_message_id, Some(201));
            let inbox = store.metadata().stat("/Inbox/phone_pic.jpg")?.unwrap();
            assert_eq!(inbox.telegram_message_id, Some(202));
            Ok(())
        })
        .unwrap();
}

#[test]
fn flush_manifest_compare_and_merges_remote_revision_and_retries_flood_wait() {
    use crate::tg_store::{FileReference, Manifest};

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_merge_flood"));

    // Seed initial channel + revision 1.
    mock.push_response("getChats", json!({ "@type": "chats", "chat_ids": [] }));
    mock.push_response(
        "createNewSupergroupChat",
        channel_chat_json(-100777, 777, "ARC Drive"),
    );
    let mut base = Manifest::empty(1_000);
    base.revision = 1;
    mock.push_response(
        "getChatPinnedMessage",
        text_message_json(10, -100777, 1, &base.to_json().unwrap()),
    );
    drive.sync_at(1_000).unwrap();

    // Local device adds /Local/a.txt.
    drive
        .with_store(|store| {
            store.metadata().upsert_file(
                FileReference::new(
                    "/Local/a.txt",
                    10,
                    2_000,
                    Some("1".repeat(64)),
                    101,
                    "f101",
                    None,
                )?,
                2_000,
            )?;
            Ok(())
        })
        .unwrap();

    // Meanwhile, another device already committed revision 2 with /Remote/b.txt.
    let mut remote_rev2 = Manifest::empty(2_500);
    remote_rev2.revision = 2;
    remote_rev2.files.push(
        FileReference::new(
            "/Remote/b.txt",
            20,
            2_500,
            Some("2".repeat(64)),
            102,
            "f102",
            None,
        )
        .unwrap(),
    );
    mock.push_response(
        "getChatPinnedMessage",
        text_message_json(20, -100777, 2, &remote_rev2.to_json().unwrap()),
    );

    // First sendMessage hits FLOOD_WAIT, second succeeds, pinChatMessage hits FLOOD_WAIT then succeeds.
    mock.push_response(
        "sendMessage",
        json!({ "@type": "error", "code": 429, "message": "Too Many Requests: retry after 2" }),
    );
    mock.push_response("sendMessage", text_message_json(30, -100777, 3, "{}"));
    mock.push_response(
        "pinChatMessage",
        json!({ "@type": "error", "code": 420, "message": "FLOOD_WAIT_1" }),
    );
    mock.push_response("pinChatMessage", json!({ "@type": "ok" }));

    let flushed = drive.flush_manifest_now_at(3_000).unwrap();
    assert_eq!(flushed.revision, 3);
    assert_eq!(flushed.message_id, 30);
    assert!(flushed.conflicts.is_empty());

    // Local SQLite now has BOTH /Local/a.txt and /Remote/b.txt and dirty_ops == 0!
    drive
        .with_store(|store| {
            assert!(store.metadata().stat("/Local/a.txt")?.is_some());
            assert!(store.metadata().stat("/Remote/b.txt")?.is_some());
            assert_eq!(store.metadata().dirty_state()?.dirty_ops, 0);
            assert_eq!(store.metadata().dirty_state()?.last_committed_revision, 3);
            Ok(())
        })
        .unwrap();
}

#[test]
fn reconcile_missing_message_cleans_local_entry_without_telegram_delete() {
    use crate::tg_store::FileReference;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_reconcile"));
    drive.set_online(false);

    drive
        .with_store(|store| {
            store.metadata().upsert_file(
                FileReference::new(
                    "/Gone/lost.bin",
                    64,
                    1_000,
                    Some("c".repeat(64)),
                    888,
                    "f888",
                    None,
                )?,
                1_000,
            )?;
            Ok(())
        })
        .unwrap();

    assert!(
        drive
            .reconcile_missing_message_at("/Gone/lost.bin", 2_000)
            .unwrap()
    );
    assert!(
        !drive
            .reconcile_missing_message_at("/Gone/lost.bin", 2_100)
            .unwrap()
    );

    // Must not have called deleteMessages on Telegram.
    assert!(
        !mock
            .sent_requests()
            .iter()
            .any(|(_, req)| req["@type"] == "deleteMessages")
    );

    drive
        .with_store(|store| {
            assert!(store.metadata().stat("/Gone/lost.bin")?.is_none());
            Ok(())
        })
        .unwrap();
}

fn seed_ready_channel(mock: &Arc<MockTdJson>, drive: &TelegramDrive, chat_id: i64) {
    mock.push_response("getChats", json!({ "@type": "chats", "chat_ids": [] }));
    mock.push_response(
        "createNewSupergroupChat",
        channel_chat_json(chat_id, chat_id.abs(), "ARC Drive"),
    );
    let _ = drive.ensure_drive_channel().unwrap();
}

#[test]
fn upload_dedup_collision_policies_and_lossless_caption_metadata() {
    use crate::tg::QueueStepOutcome;
    use crate::tg_store::parse_caption;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_upload_dedup"));
    seed_ready_channel(&mock, &drive, -100111);

    let file_a = tmp.path().join("photo.png");
    let file_a_copy = tmp.path().join("photo_dup.png");
    let file_b = tmp.path().join("photo_v2.png");
    std::fs::write(&file_a, b"lossless png bytes 12345").unwrap();
    std::fs::write(&file_a_copy, b"lossless png bytes 12345").unwrap();
    std::fs::write(&file_b, b"different bytes 999").unwrap();

    // 1. First upload sends lossless inputMessageDocument with [arc-drive:v1] caption.
    drive
        .enqueue_upload_at(
            EnqueueUpload {
                local_source_path: file_a,
                target_drive_path: "/Photos/photo.png".to_owned(),
                collision_policy: CollisionPolicy::Replace,
                is_live_edit: false,
            },
            1_000,
        )
        .unwrap();
    mock.push_response(
        "sendMessage",
        doc_message_json(500, -100111, 1, 10, "rem_500", "photo.png", 24, ""),
    );

    let step1 = drive.process_upload_queue_once_at(1_000).unwrap();
    let QueueStepOutcome::Uploaded { outcome: out1, .. } = step1 else {
        panic!("expected Uploaded, got {step1:?}");
    };
    assert!(!out1.deduplicated);
    assert_eq!(out1.message_id, 500);
    assert_eq!(out1.path, "/Photos/photo.png");

    // Verify wire request used inputMessageDocument + disable_content_type_detection + CaptionMetadata.
    let send_reqs: Vec<Value> = mock
        .sent_requests()
        .into_iter()
        .filter(|(_, v)| v.get("@type").and_then(Value::as_str) == Some("sendMessage"))
        .map(|(_, v)| v)
        .collect();
    assert_eq!(send_reqs.len(), 1);
    let content = &send_reqs[0]["input_message_content"];
    assert_eq!(content["@type"], "inputMessageDocument");
    assert_eq!(content["document"]["@type"], "inputDocument");
    assert_eq!(content["document"]["disable_content_type_detection"], true);
    let parsed_cap = parse_caption(content["caption"]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed_cap.path, "/Photos/photo.png");
    assert_eq!(parsed_cap.sha256.as_deref(), Some(out1.sha256.as_str()));

    // 2. Second upload with identical SHA-256 and KeepBoth skips network upload completely!
    drive
        .enqueue_upload_at(
            EnqueueUpload {
                local_source_path: file_a_copy,
                target_drive_path: "/Photos/photo.png".to_owned(),
                collision_policy: CollisionPolicy::KeepBoth,
                is_live_edit: false,
            },
            1_100,
        )
        .unwrap();
    let step2 = drive.process_upload_queue_once_at(1_100).unwrap();
    let QueueStepOutcome::Uploaded { outcome: out2, .. } = step2 else {
        panic!("expected dedup Uploaded, got {step2:?}");
    };
    assert!(out2.deduplicated);
    assert_eq!(out2.message_id, 500);
    assert_eq!(out2.path, "/Photos/photo (2).png");

    // Confirm ZERO additional sendMessage calls occurred.
    let send_count_after_dedup = mock
        .sent_requests()
        .iter()
        .filter(|(_, v)| v.get("@type").and_then(Value::as_str) == Some("sendMessage"))
        .count();
    assert_eq!(send_count_after_dedup, 1);

    // 3. CollisionPolicy::Skip leaves existing file untouched and marks job Done.
    drive
        .enqueue_upload_at(
            EnqueueUpload {
                local_source_path: file_b,
                target_drive_path: "/Photos/photo.png".to_owned(),
                collision_policy: CollisionPolicy::Skip,
                is_live_edit: false,
            },
            1_200,
        )
        .unwrap();
    let step3 = drive.process_upload_queue_once_at(1_200).unwrap();
    assert!(matches!(
        step3,
        QueueStepOutcome::Skipped { ref target_path, .. } if target_path == "/Photos/photo.png"
    ));
    assert_eq!(drive.pending_uploads_count().unwrap(), 0);
}

fn enqueue_and_process(
    drive: &TelegramDrive,
    local_source_path: std::path::PathBuf,
    target_drive_path: &str,
    is_live_edit: bool,
    now_ms: i64,
) -> crate::tg::UploadOutcome {
    drive
        .enqueue_upload_at(
            EnqueueUpload {
                local_source_path,
                target_drive_path: target_drive_path.to_owned(),
                collision_policy: CollisionPolicy::Replace,
                is_live_edit,
            },
            now_ms,
        )
        .unwrap();
    match drive.process_upload_queue_once_at(now_ms).unwrap() {
        crate::tg::QueueStepOutcome::Uploaded { outcome, .. } => outcome,
        other => panic!("expected Uploaded, got {other:?}"),
    }
}

fn recorded_delete_ids(mock: &MockTdJson) -> Vec<Vec<i64>> {
    mock.sent_requests()
        .into_iter()
        .filter(|(_, v)| v.get("@type").and_then(Value::as_str) == Some("deleteMessages"))
        .map(|(_, v)| {
            v["message_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_i64().unwrap())
                .collect()
        })
        .collect()
}

#[test]
fn trash_soft_delete_restore_empty_trash_and_live_edit_enforce_refcount() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_refcount"));
    seed_ready_channel(&mock, &drive, -100222);

    let orig = tmp.path().join("doc.txt");
    let edited = tmp.path().join("doc_edited.txt");
    let edited_v3 = tmp.path().join("doc_v3.txt");
    std::fs::write(&orig, b"shared content v1").unwrap();
    std::fs::write(&edited, b"edited content v2").unwrap();
    std::fs::write(&edited_v3, b"edited content v3!").unwrap();

    // Upload original -> msg 600, then dedup copy -> also msg 600 (ref_count = 2).
    mock.push_response(
        "sendMessage",
        doc_message_json(600, -100222, 1, 1, "rem_600", "doc.txt", 17, ""),
    );
    let _ = enqueue_and_process(&drive, orig.clone(), "/Work/doc.txt", false, 1_000);
    let dup = enqueue_and_process(&drive, orig, "/Backup/doc.txt", false, 1_050);
    assert!(dup.deduplicated && dup.message_id == 600);

    // Soft-delete /Work/doc.txt -> virtual /.trash shows it; restore and re-trash cleanly.
    let trashed = drive.move_to_trash_at("/Work/doc.txt", 1_100).unwrap();
    assert_eq!(trashed.len(), 1);
    assert_eq!(&*drive.list_dir("/.trash").unwrap()[0].name, "doc.txt");
    let restored = drive
        .restore_from_trash_at(&trashed[0].id, None, 1_150)
        .unwrap();
    assert_eq!(restored.path, "/Work/doc.txt");
    assert!(drive.list_dir("/.trash").unwrap().is_empty());
    assert_eq!(
        drive
            .move_to_trash_at("/Work/doc.txt", 1_200)
            .unwrap()
            .len(),
        1
    );

    // Live-edit /Backup/doc.txt -> uploads msg 601; msg 600 is STILL in Trash so NOT deleted!
    mock.push_response(
        "sendMessage",
        doc_message_json(601, -100222, 2, 2, "rem_601", "doc_edited.txt", 17, ""),
    );
    let edit_out = enqueue_and_process(&drive, edited, "/Backup/doc.txt", true, 1_300);
    assert_eq!(edit_out.message_id, 601);
    assert_eq!(edit_out.deleted_superseded_message_id, None);
    assert!(recorded_delete_ids(&mock).is_empty());

    // Empty Trash -> msg 600 ref-count hits 0 -> deleteMessages([600]).
    mock.push_response("deleteMessages", json!({ "@type": "ok" }));
    assert_eq!(drive.empty_trash_at(1_400).unwrap(), vec![600]);

    // Second live-edit on /Backup/doc.txt (only ref on 601) -> uploads 602 and deletes 601!
    mock.push_response(
        "sendMessage",
        doc_message_json(602, -100222, 3, 3, "rem_602", "doc_v3.txt", 18, ""),
    );
    mock.push_response("deleteMessages", json!({ "@type": "ok" }));
    let edit_out2 = enqueue_and_process(&drive, edited_v3, "/Backup/doc.txt", true, 1_500);
    assert_eq!(edit_out2.message_id, 602);
    assert_eq!(edit_out2.deleted_superseded_message_id, Some(601));
    assert_eq!(recorded_delete_ids(&mock), vec![vec![600], vec![601]]);
}

fn verify_offline_reads_and_mutation_guards(drive: &TelegramDrive) {
    use crate::hub::NoProgress;
    use crate::tg_store::SearchQuery;

    assert_eq!(drive.list_dir("/Docs").unwrap().len(), 2);
    assert_eq!(drive.stat("/Docs/notes.txt").unwrap().size, 30);
    let hits = drive.search(&SearchQuery::text("notes")).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "/Docs/notes.txt");
    assert_eq!(drive.read_head("/Docs/notes.txt", 5).unwrap(), b"Hello");
    let mut downloaded = Vec::new();
    drive
        .download_to("/Docs/notes.txt", &mut downloaded, &NoProgress)
        .unwrap();
    assert_eq!(downloaded, b"Hello ARC Drive offline cache!");
    assert!(drive.list_dir("/Inbox").unwrap().is_empty());

    assert!(matches!(
        drive.mkdir("/OfflineFolder"),
        Err(RemoteError::Unreachable(_))
    ));
    assert!(matches!(
        drive.rename("/Docs/notes.txt", "/Docs/n2.txt"),
        Err(RemoteError::Unreachable(_))
    ));
    assert!(matches!(
        drive.move_to_trash("/Docs/notes.txt"),
        Err(RemoteError::Unreachable(_))
    ));
}

#[test]
fn offline_browse_search_cache_online_mutations_retry_backoff_and_deleted_msg_error() {
    use crate::hub::NoProgress;
    use crate::tg::QueueStepOutcome;
    use crate::tg_store::FileReference;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_offline"));
    seed_ready_channel(&mock, &drive, -100333);

    let src = tmp.path().join("notes.txt");
    std::fs::write(&src, b"Hello ARC Drive offline cache!").unwrap();
    mock.push_response(
        "sendMessage",
        doc_message_json(700, -100333, 1, 1, "rem_700", "notes.txt", 30, ""),
    );
    let _ = enqueue_and_process(&drive, src, "/Docs/notes.txt", false, 1_000);

    // Add a second uncached file to test external deletion detection.
    drive
        .with_store(|store| {
            store.metadata().upsert_file(
                FileReference::new(
                    "/Docs/ext_deleted.txt",
                    12,
                    1_100,
                    Some("d".repeat(64)),
                    701,
                    "rem_701",
                    None,
                )?,
                1_100,
            )?;
            Ok(())
        })
        .unwrap();

    drive.set_online(false);
    verify_offline_reads_and_mutation_guards(&drive);

    // Queue while offline -> worker returns Offline; back online -> FLOOD_WAIT_5 -> retry succeeds.
    let queued_src = tmp.path().join("queued_offline.txt");
    std::fs::write(&queued_src, b"queued while offline").unwrap();
    drive
        .enqueue_upload_at(
            EnqueueUpload {
                local_source_path: queued_src,
                target_drive_path: "/Docs/queued_offline.txt".to_owned(),
                collision_policy: CollisionPolicy::Replace,
                is_live_edit: false,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(
        drive.process_upload_queue_once_at(2_000).unwrap(),
        QueueStepOutcome::Offline
    );

    drive.set_online(true);
    mock.push_response(
        "sendMessage",
        json!({ "@type": "error", "code": 420, "message": "FLOOD_WAIT_5" }),
    );
    assert!(matches!(
        drive.process_upload_queue_once_at(2_100).unwrap(),
        QueueStepOutcome::DeferredRetry {
            retry_after_ms: 5_000,
            ..
        }
    ));
    assert_eq!(
        drive.process_upload_queue_once_at(5_000).unwrap(),
        QueueStepOutcome::Empty
    );
    mock.push_response(
        "sendMessage",
        doc_message_json(702, -100333, 3, 3, "rem_702", "queued_offline.txt", 20, ""),
    );
    assert!(matches!(
        drive.process_upload_queue_once_at(7_100).unwrap(),
        QueueStepOutcome::Uploaded { outcome, .. } if outcome.message_id == 702
    ));

    // Downloading a file manually deleted in Telegram gives a clear error.
    mock.push_response(
        "getMessage",
        json!({ "@type": "error", "code": 404, "message": "Message not found" }),
    );
    let err = drive
        .download_to("/Docs/ext_deleted.txt", &mut Vec::new(), &NoProgress)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("deleted in Telegram outside ARC Drive")
    );

    // 2 GB standard size limit enforced upfront (ADR-0003).
    let oversized = drive.upload_stream(
        "/Docs/huge.iso",
        &mut std::io::empty(),
        STANDARD_MAX_FILE_SIZE + 1,
        &NoProgress,
    );
    assert!(
        oversized
            .unwrap_err()
            .to_string()
            .contains("standard 2 GB limit")
    );
}

struct TestNoHttp;
impl crate::dav::Transport for TestNoHttp {
    fn send(
        &self,
        _: crate::dav::Request<'_>,
        _: &mut dyn std::io::Write,
        _: crate::dav::Progress<'_>,
    ) -> crate::RemoteResult<u16> {
        Err(RemoteError::Server("no http".into()))
    }
}

fn e2e_setup_device_a(
    mock_a: &Arc<MockTdJson>,
    drive_a: &Arc<TelegramDrive>,
    remotes: &Arc<crate::hub::Remotes>,
) -> (String, String) {
    use arke_core::remote::RemoteUrl;

    use crate::hub::NoProgress;

    remotes.set_telegram(Some(Arc::clone(drive_a)));

    mock_a.push_response("setTdlibParameters", json!({ "@type": "ok" }));
    mock_a.push_response(
        "getAuthorizationState",
        json!({ "@type": "authorizationStateWaitPhoneNumber" }),
    );
    assert_eq!(drive_a.init_tdlib().unwrap(), AuthState::WaitPhoneNumber);

    mock_a.push_response("setAuthenticationPhoneNumber", json!({ "@type": "ok" }));
    mock_a.push_response(
        "getAuthorizationState",
        json!({ "@type": "authorizationStateWaitCode" }),
    );
    assert!(matches!(
        drive_a.submit_phone_number("+15550001111").unwrap(),
        AuthState::WaitCode { .. }
    ));

    mock_a.push_response("checkAuthenticationCode", json!({ "@type": "ok" }));
    mock_a.push_response(
        "getAuthorizationState",
        json!({ "@type": "authorizationStateReady" }),
    );
    mock_a.push_response("getMe", user_json(99, "Nehal", "nehal", true));
    assert_eq!(drive_a.submit_auth_code("99999").unwrap(), AuthState::Ready);
    assert_eq!(drive_a.max_file_size(), PREMIUM_MAX_FILE_SIZE);

    seed_ready_channel(mock_a, drive_a, -100888);
    remotes
        .mkdir(&RemoteUrl::from_path(Path::new("tg://drive/Projects")).unwrap())
        .unwrap();

    let report_bytes = b"ARC Drive Q4 Engineering Report";
    mock_a.push_response(
        "sendMessage",
        doc_message_json(1001, -100888, 10, 1, "rem_1001", "report.txt", 31, ""),
    );
    remotes
        .upload_file(
            Path::new("report.txt"),
            &RemoteUrl::from_path(Path::new("tg://drive/Projects/report.txt")).unwrap(),
            &mut &report_bytes[..],
            report_bytes.len() as u64,
            &NoProgress,
        )
        .unwrap();
    // Dedup upload of identical bytes at second path -> zero extra sendMessage!
    remotes
        .upload_file(
            Path::new("copy.txt"),
            &RemoteUrl::from_path(Path::new("tg://drive/Projects/copy.txt")).unwrap(),
            &mut &report_bytes[..],
            report_bytes.len() as u64,
            &NoProgress,
        )
        .unwrap();

    mock_a.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    mock_a.push_response("sendMessage", text_message_json(2000, -100888, 20, "{}"));
    mock_a.push_response("pinChatMessage", json!({ "@type": "ok" }));
    assert_eq!(
        drive_a.flush_manifest_now_at(20_000).unwrap().message_id,
        2000
    );

    let manifest_json = mock_a
        .sent_requests()
        .into_iter()
        .rev()
        .find_map(|(_, req)| {
            (req.get("@type").and_then(Value::as_str) == Some("sendMessage")
                && req["input_message_content"]["@type"] == "inputMessageText")
                .then(|| {
                    req["input_message_content"]["text"]["text"]
                        .as_str()
                        .map(str::to_owned)
                })
                .flatten()
        })
        .unwrap();
    let doc_caption = mock_a
        .sent_requests()
        .into_iter()
        .find_map(|(_, req)| {
            (req.get("@type").and_then(Value::as_str) == Some("sendMessage")
                && req["input_message_content"]["@type"] == "inputMessageDocument")
                .then(|| {
                    req["input_message_content"]["caption"]["text"]
                        .as_str()
                        .map(str::to_owned)
                })
                .flatten()
        })
        .unwrap();
    (manifest_json, doc_caption)
}

fn e2e_verify_device_b(acct_b: &Path, manifest_json: &str, doc_caption: &str) {
    let mock_b = Arc::new(MockTdJson::new());
    let drive_b = signed_in_drive(&mock_b, acct_b);
    mock_b.push_response(
        "getChats",
        json!({ "@type": "chats", "chat_ids": [-100888] }),
    );
    mock_b.push_response("getChat", channel_chat_json(-100888, 888, "ARC Drive"));
    mock_b.push_response(
        "getSupergroupFullInfo",
        json!({ "@type": "supergroupFullInfo", "description": "ARC Drive [arc-drive:v1]" }),
    );
    mock_b.push_response(
        "getChatPinnedMessage",
        text_message_json(2000, -100888, 20, manifest_json),
    );
    let sync_b = drive_b.sync_at(25_000).unwrap();
    assert!(!sync_b.recovered_from_history);
    assert_eq!(drive_b.list_dir("/Projects").unwrap().len(), 2);

    // Pin loss -> Caption Metadata recovery + unmanaged /Inbox.
    mock_b.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    mock_b.push_response(
        "getChatHistory",
        json!({
            "@type": "messages",
            "messages": [
                doc_message_json(1001, -100888, 10, 1, "rem_1001", "report.txt", 31, doc_caption),
                doc_message_json(1002, -100888, 15, 2, "rem_1002", "voice_note.ogg", 500, ""),
            ]
        }),
    );
    mock_b.push_response(
        "getChatHistory",
        json!({ "@type": "messages", "messages": [] }),
    );
    mock_b.push_response("sendMessage", text_message_json(2001, -100888, 30, "{}"));
    mock_b.push_response("pinChatMessage", json!({ "@type": "ok" }));
    let recovered_b = drive_b.sync_at(30_000).unwrap();
    assert!(recovered_b.recovered_from_history);
    assert_eq!(recovered_b.recovered_managed_files, 1);
    assert_eq!(recovered_b.recovered_inbox_files, 1);
    assert_eq!(drive_b.list_dir("/Inbox").unwrap().len(), 1);
}

#[test]
fn full_end_to_end_lifecycle_through_remotes_and_routing_fs() {
    use arke_core::fake::FakeFs;
    use arke_core::fs::Fs as _;
    use arke_core::remote::RemoteUrl;

    use crate::hub::{NoProgress, Remotes, RemotesConfig};
    use crate::routing::RoutingFs;
    use crate::tg::QueueStepOutcome;
    use crate::tg_store::SearchQuery;

    let tmp = tempfile::tempdir().unwrap();
    let acct_a = tmp.path().join("device_a");
    let acct_b = tmp.path().join("device_b");

    let remotes = Remotes::new(RemotesConfig {
        known_hosts: None,
        cache_dir: tmp.path().join("hub_cache"),
        secrets: Arc::new(crate::creds::NoSecrets),
        transport: Arc::new(TestNoHttp),
        portable: Arc::new(crate::mtp::NoDevices),
    });
    let root_url = RemoteUrl::from_path(Path::new("tg://drive")).unwrap();
    assert!(matches!(
        remotes.list(&root_url),
        Err(RemoteError::NeedsLogin)
    ));
    assert!(Remotes::is_telegram(&root_url));

    let mock_a = Arc::new(MockTdJson::new());
    let drive_a = Arc::new(test_drive(&mock_a, &acct_a));
    let (manifest_json, doc_caption) = e2e_setup_device_a(&mock_a, &drive_a, &remotes);
    e2e_verify_device_b(&acct_b, &manifest_json, &doc_caption);

    // Device A via RoutingFs + Remotes: rename, Trash soft-delete, live-edit, search, logout!
    let fs = RoutingFs::new(FakeFs::new(), Arc::clone(&remotes));
    remotes
        .rename(
            &RemoteUrl::from_path(Path::new("tg://drive/Projects/copy.txt")).unwrap(),
            &RemoteUrl::from_path(Path::new("tg://drive/Projects/copy_renamed.txt")).unwrap(),
        )
        .unwrap();
    remotes
        .delete(
            &RemoteUrl::from_path(Path::new("tg://drive/Projects/copy_renamed.txt")).unwrap(),
            &NoProgress,
        )
        .unwrap();
    assert_eq!(
        fs.read_dir(Path::new("tg://drive/.trash")).unwrap().count(),
        1
    );

    let cached_path = drive_a
        .fetch_to_cache("/Projects/report.txt", 1024 * 1024)
        .unwrap();
    std::fs::write(&cached_path, b"ARC Drive Q4 Engineering Report v2").unwrap();
    drive_a
        .enqueue_live_edit(&cached_path, "/Projects/report.txt")
        .unwrap();
    mock_a.push_response(
        "sendMessage",
        doc_message_json(1003, -100888, 40, 3, "rem_1003", "report.txt", 34, ""),
    );
    assert!(matches!(
        drive_a.process_upload_queue_once_at(40_000).unwrap(),
        QueueStepOutcome::Uploaded { outcome, .. }
            if outcome.message_id == 1003 && outcome.deleted_superseded_message_id.is_none()
    ));

    mock_a.push_response("deleteMessages", json!({ "@type": "ok" }));
    assert_eq!(drive_a.empty_trash_at(45_000).unwrap(), vec![1001]);

    drive_a.set_online(false);
    assert_eq!(
        drive_a.search(&SearchQuery::text("report")).unwrap()[0].path,
        "/Projects/report.txt"
    );
    assert_eq!(
        fs.read_head(Path::new("tg://drive/Projects/report.txt"), 9)
            .unwrap(),
        b"ARC Drive"
    );

    drive_a.set_online(true);
    mock_a.push_response("logOut", json!({ "@type": "ok" }));
    mock_a.push_update(json!({
        "@type": "updateAuthorizationState",
        "authorization_state": { "@type": "authorizationStateClosed" }
    }));
    let logout = drive_a.logout(false).unwrap();
    assert!(logout.tdlib_logged_out);
    assert!(!acct_a.exists());
    remotes.set_telegram(None);
    assert!(matches!(
        remotes.list(&root_url),
        Err(RemoteError::NeedsLogin)
    ));
}

fn push_manifest_and_unmanaged_history(mock: &MockTdJson, manifest_caption: &str) {
    mock.push_response(
        "getChatHistory",
        json!({
            "@type": "messages",
            "messages": [
                doc_message_json(9900, -100999, 100, 99, "rem_manifest", "upload-1-1.manifest.json", 6000, manifest_caption),
                doc_message_json(9901, -100999, 101, 100, "rem_user", "camera.jpg", 2048, ""),
            ]
        }),
    );
    mock.push_response(
        "getChatHistory",
        json!({ "@type": "messages", "messages": [] }),
    );
}

fn inbox_names(drive: &TelegramDrive) -> Vec<String> {
    drive
        .list_dir("/Inbox")
        .unwrap()
        .into_iter()
        .map(|e| e.name.to_string())
        .collect()
}

#[test]
fn large_document_manifest_is_tagged_and_never_leaks_into_inbox_or_recovery() {
    use crate::tg::sync::MANIFEST_DOCUMENT_MARKER;
    use crate::tg_store::FileReference;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_doc_manifest"));
    seed_ready_channel(&mock, &drive, -100999);

    // Seed enough entries so serialized Manifest JSON exceeds Telegram's 4096-char text limit.
    drive
        .with_store(|store| {
            for i in 0..35 {
                let path =
                    format!("/VeryLongArchiveFolderName/Subfolder_{i:02}/document_{i:02}.pdf");
                store.metadata().upsert_file(
                    FileReference::new(
                        &path,
                        4096,
                        10_000 + i64::from(i),
                        Some(format!("{i:064x}")),
                        5_000 + i64::from(i),
                        format!("rem_{i}"),
                        Some("application/pdf".to_owned()),
                    )?,
                    10_000,
                )?;
            }
            Ok(())
        })
        .unwrap();

    mock.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    mock.push_response(
        "sendMessage",
        doc_message_json(
            9900,
            -100999,
            100,
            99,
            "rem_manifest",
            "upload-1-1.manifest.json",
            6000,
            "",
        ),
    );
    mock.push_response("pinChatMessage", json!({ "@type": "ok" }));
    assert_eq!(
        drive.flush_manifest_now_at(20_000).unwrap().message_id,
        9900
    );

    let manifest_caption = mock
        .sent_requests()
        .into_iter()
        .rev()
        .find_map(|(_, req)| {
            (req.get("@type").and_then(Value::as_str) == Some("sendMessage")
                && req["input_message_content"]["@type"] == "inputMessageDocument")
                .then(|| {
                    req["input_message_content"]["caption"]["text"]
                        .as_str()
                        .map(str::to_owned)
                })
                .flatten()
        })
        .unwrap();
    assert!(manifest_caption.starts_with(MANIFEST_DOCUMENT_MARKER));

    // 1. sync_inbox must skip the Manifest document and only surface true unmanaged files.
    push_manifest_and_unmanaged_history(&mock, &manifest_caption);
    assert_eq!(drive.sync_inbox_at(21_000).unwrap(), 1);
    assert_eq!(inbox_names(&drive), vec!["camera.jpg"]);

    // 2. Pin-loss history recovery must also skip the Manifest document.
    mock.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    push_manifest_and_unmanaged_history(&mock, &manifest_caption);
    mock.push_response("sendMessage", text_message_json(9902, -100999, 102, "{}"));
    mock.push_response("pinChatMessage", json!({ "@type": "ok" }));
    let recovered = drive.sync_at(22_000).unwrap();
    assert!(recovered.recovered_from_history);
    assert_eq!(recovered.recovered_inbox_files, 1);
    assert_eq!(inbox_names(&drive), vec!["camera.jpg"]);
}

#[test]
fn offline_upload_stream_cleans_up_staged_file_after_queue_completion() {
    use crate::hub::NoProgress;
    use crate::tg::QueueStepOutcome;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let acct_dir = tmp.path().join("acct_staging_cleanup");
    let drive = signed_in_drive(&mock, &acct_dir);
    seed_ready_channel(&mock, &drive, -100666);

    // Go offline and call upload_stream -> stages file under <account_dir>/staging/.
    drive.set_online(false);
    let payload = b"staged offline bytes";
    drive
        .upload_stream(
            "/Docs/staged.txt",
            &mut &payload[..],
            payload.len() as u64,
            &NoProgress,
        )
        .unwrap();

    let jobs = drive.list_upload_queue(false).unwrap();
    assert_eq!(jobs.len(), 1);
    let staged_path = jobs[0].local_source_path.clone();
    assert!(staged_path.starts_with(acct_dir.join("staging")));
    assert!(staged_path.is_file());

    // Also enqueue a user-owned file outside staging to confirm it is NOT deleted.
    let user_file = tmp.path().join("user_owned.txt");
    std::fs::write(&user_file, b"keep this user file").unwrap();
    drive
        .enqueue_upload_at(
            EnqueueUpload {
                local_source_path: user_file.clone(),
                target_drive_path: "/Docs/user_owned.txt".to_owned(),
                collision_policy: CollisionPolicy::Replace,
                is_live_edit: false,
            },
            2_000,
        )
        .unwrap();

    // Come back online and process both jobs.
    drive.set_online(true);
    mock.push_response(
        "sendMessage",
        doc_message_json(8001, -100666, 10, 1, "rem_8001", "staged.txt", 20, ""),
    );
    assert!(matches!(
        drive.process_upload_queue_once_at(3_000).unwrap(),
        QueueStepOutcome::Uploaded { .. }
    ));
    assert!(
        !staged_path.exists(),
        "staged file should be removed after upload"
    );

    mock.push_response(
        "sendMessage",
        doc_message_json(8002, -100666, 11, 2, "rem_8002", "user_owned.txt", 19, ""),
    );
    assert!(matches!(
        drive.process_upload_queue_once_at(3_100).unwrap(),
        QueueStepOutcome::Uploaded { .. }
    ));
    assert!(user_file.exists(), "user-owned file must never be deleted");
}

#[test]
fn foreground_upload_guard_and_throttled_manifest_flood_wait_cooldown_never_stall() {
    use crate::tg::QueueStepOutcome;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_fg_cooldown"));
    seed_ready_channel(&mock, &drive, -100777);

    // 1. While a foreground upload batch guard is held, `maybe_flush_manifest_at` and
    //    `process_upload_job_with_progress` must NOT fire `pinChatMessage`, even past 10 ops.
    let fg = drive.begin_foreground_upload();
    assert!(drive.has_foreground_uploads());
    for i in 0..12 {
        let local = tmp.path().join(format!("img_{i}.png"));
        std::fs::write(&local, format!("payload-{i}")).unwrap();
        let job = drive
            .enqueue_upload_at(
                EnqueueUpload {
                    local_source_path: local,
                    target_drive_path: format!("/Batch/img_{i}.png"),
                    collision_policy: CollisionPolicy::KeepBoth,
                    is_live_edit: false,
                },
                1_000 + i,
            )
            .unwrap();
        mock.push_response(
            "sendMessage",
            doc_message_json(
                5000 + i,
                -100777,
                100 + i,
                10 + i as i32,
                &format!("rem_{i}"),
                &format!("img_{i}.png"),
                9,
                "",
            ),
        );
        let step = drive
            .process_upload_job_with_progress(job.id, None)
            .unwrap();
        assert!(matches!(step, QueueStepOutcome::Uploaded { .. }));
    }
    assert!(drive.maybe_flush_manifest_at(10_000).unwrap().is_none());
    let pin_count_during_batch = mock
        .sent_requests()
        .iter()
        .filter(|(_, req)| req.get("@type").and_then(Value::as_str) == Some("pinChatMessage"))
        .count();
    assert_eq!(
        pin_count_during_batch, 0,
        "foreground batch must not pin manifest per file"
    );
    drop(fg);
    assert!(!drive.has_foreground_uploads());

    // 2. Once the batch ends, a throttled flush hitting `FLOOD_WAIT_120` must return Ok(None)
    //    immediately (recording cooldown) instead of blocking or failing.
    mock.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    mock.push_response("sendMessage", text_message_json(6001, -100777, 200, "{}"));
    mock.push_response(
        "pinChatMessage",
        json!({ "@type": "error", "code": 420, "message": "FLOOD_WAIT_120" }),
    );
    assert!(drive.maybe_flush_manifest_at(20_000).unwrap().is_none());

    // 3. Before the 120s cooldown expires, subsequent calls are no-ops (no RPCs sent).
    let reqs_before = mock.sent_requests().len();
    assert!(drive.maybe_flush_manifest_at(100_000).unwrap().is_none());
    assert_eq!(mock.sent_requests().len(), reqs_before);

    // 4. After the 120s cooldown expires (20_000 + 120_000 = 140_000), the flush succeeds.
    mock.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    mock.push_response("sendMessage", text_message_json(6002, -100777, 300, "{}"));
    mock.push_response("pinChatMessage", json!({ "@type": "ok" }));
    let flushed = drive.maybe_flush_manifest_at(140_000).unwrap().unwrap();
    assert_eq!(flushed.message_id, 6002);
}

#[test]
fn pin_to_device_downloads_and_free_up_space_rejects_dirty_uploads() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_pin_free"));

    // Setup Drive Channel with one file (/Docs/report.txt -> msg 801).
    let remote_file = tmp.path().join("td_remote_report.txt");
    std::fs::write(&remote_file, b"important cloud report").unwrap();
    let hash = crate::tg_store::hash_bytes(b"important cloud report");

    mock.push_response("getChats", json!({ "@type": "chats", "chat_ids": [] }));
    mock.push_response(
        "createNewSupergroupChat",
        channel_chat_json(-100888, 888, "ARC Drive"),
    );
    drive.ensure_drive_channel().unwrap();

    drive
        .with_store(|store| {
            store.metadata().upsert_file(
                crate::tg_store::FileReference::new(
                    "/Docs/report.txt",
                    22,
                    1_000,
                    Some(hash.clone()),
                    801,
                    "rem_801",
                    Some("text/plain".to_owned()),
                )?,
                1_000,
            )?;
            Ok(())
        })
        .unwrap();

    // Pin to device downloads into Content Cache and marks pinned.
    mock.push_response(
        "getMessage",
        doc_message_json(801, -100888, 10, 801, "rem_801", "report.txt", 22, ""),
    );
    mock.push_response(
        "downloadFile",
        json!({
            "@type": "file",
            "id": 801,
            "size": 22,
            "local": {
                "path": remote_file.to_string_lossy(),
                "is_downloading_completed": true,
                "downloaded_size": 22
            },
            "remote": { "id": "rem_801", "is_uploading_completed": true }
        }),
    );

    let cached_path = drive.pin_to_device("/Docs/report.txt").unwrap();
    assert!(cached_path.is_file());
    assert!(drive.is_pinned("/Docs/report.txt").unwrap());

    // Enqueue a pending live-edit upload for the same path -> Free up space MUST refuse.
    let job = drive
        .enqueue_live_edit(cached_path.clone(), "/Docs/report.txt")
        .unwrap();
    let err = drive.free_up_space("/Docs/report.txt").unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("unsynced")
            || err.to_string().to_ascii_lowercase().contains("pending"),
        "expected unsynced upload guard error, got: {err}"
    );
    assert!(
        cached_path.is_file(),
        "dirty cached file must not be removed"
    );

    // Once the pending upload is cleared, editing cached bytes locally (during debounce before
    // enqueue) must STILL cause Free up space to refuse eviction so un-enqueued edits aren't lost.
    assert!(drive.cancel_upload_job(job.id).unwrap());
    std::fs::write(&cached_path, b"unsaved local edit during debounce").unwrap();
    let dirty_err = drive.free_up_space("/Docs/report.txt").unwrap_err();
    assert!(
        dirty_err
            .to_string()
            .to_ascii_lowercase()
            .contains("unsynced"),
        "expected unsynced local-edit guard error, got: {dirty_err}"
    );
    assert!(
        cached_path.is_file(),
        "locally edited cache file must not be evicted"
    );

    // Restoring synced bytes allows Free up space to remove disk bytes while keeping Metadata Cache intact.
    std::fs::write(&cached_path, b"important cloud report").unwrap();
    assert!(drive.free_up_space("/Docs/report.txt").unwrap());
    assert!(!cached_path.is_file());
    assert!(!drive.is_pinned("/Docs/report.txt").unwrap());
    assert!(
        drive.stat_node("/Docs/report.txt").unwrap().is_some(),
        "Metadata Cache entry must remain intact after Free up space"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 30-day trash retention and reference counting scenario"
)]
fn purge_expired_trash_removes_entries_older_than_30_days_and_honors_file_references() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &tmp.path().join("acct_trash_retention"));

    mock.push_response("getChats", json!({ "@type": "chats", "chat_ids": [] }));
    mock.push_response(
        "createNewSupergroupChat",
        channel_chat_json(-100999, 999, "ARC Drive"),
    );
    drive.ensure_drive_channel().unwrap();

    let day_ms: i64 = 86_400_000;
    let h_unique = "a".repeat(64);
    let h_shared = "b".repeat(64);
    let h_recent = "c".repeat(64);

    drive
        .with_store(|store| {
            store.metadata().upsert_file(
                crate::tg_store::FileReference::new(
                    "/Docs/old_unique.txt",
                    10,
                    1_000,
                    Some(h_unique),
                    901,
                    "rem_901",
                    None,
                )?,
                1_000,
            )?;
            store.metadata().upsert_file(
                crate::tg_store::FileReference::new(
                    "/Docs/old_shared.txt",
                    10,
                    1_000,
                    Some(h_shared.clone()),
                    902,
                    "rem_902",
                    None,
                )?,
                1_000,
            )?;
            store.metadata().upsert_file(
                crate::tg_store::FileReference::new(
                    "/Docs/active_copy.txt",
                    10,
                    1_000,
                    Some(h_shared),
                    902,
                    "rem_902",
                    None,
                )?,
                1_000,
            )?;
            store.metadata().upsert_file(
                crate::tg_store::FileReference::new(
                    "/Docs/recent.txt",
                    10,
                    1_000,
                    Some(h_recent),
                    903,
                    "rem_903",
                    None,
                )?,
                1_000,
            )?;
            Ok(())
        })
        .unwrap();

    // Soft-delete two files at day 0, and one file at day 20 (which triggers a Manifest flush).
    drive
        .move_to_trash_at("/Docs/old_unique.txt", 1_000)
        .unwrap();
    drive
        .move_to_trash_at("/Docs/old_shared.txt", 1_000)
        .unwrap();
    mock.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    mock.push_response("sendMessage", text_message_json(9099, -100999, 200, "{}"));
    mock.push_response("pinChatMessage", json!({ "@type": "ok" }));
    drive
        .move_to_trash_at("/Docs/recent.txt", 20 * day_ms)
        .unwrap();

    // At day 31, only entries deleted <= day 1 expire (>30 days old); Manifest flushes too.
    mock.push_response("deleteMessages", json!({ "@type": "ok" }));
    mock.push_response(
        "getChatPinnedMessage",
        json!({ "@type": "error", "code": 404, "message": "Not found" }),
    );
    mock.push_response("sendMessage", text_message_json(9100, -100999, 310, "{}"));
    mock.push_response("pinChatMessage", json!({ "@type": "ok" }));
    let report = drive
        .purge_expired_trash_at(31 * day_ms, crate::tg::TRASH_RETENTION_MS)
        .unwrap();

    assert_eq!(report.purged_entries, 2);
    assert_eq!(
        report.deleted_message_ids,
        vec![901],
        "only unreferenced message 901 should be deleted; 902 is still referenced by active_copy.txt"
    );

    let remaining = drive.list_trash().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].original_path, "/Docs/recent.txt");

    // Verify TDLib deleteMessages was called ONLY for [901].
    let delete_reqs: Vec<_> = mock
        .sent_requests()
        .into_iter()
        .filter(|(_, req)| req.get("@type").and_then(Value::as_str) == Some("deleteMessages"))
        .collect();
    assert_eq!(delete_reqs.len(), 1);
    assert_eq!(delete_reqs[0].1["message_ids"], json!([901]));
}

#[test]
fn dedup_pin_isolation_and_recursive_free_up_space_protect_pinned_and_pending_files() {
    use crate::tg_store::{FileReference, hash_bytes};

    let dir = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTdJson::new());
    let drive = signed_in_drive(&mock, &dir.path().join("acct_dedup_pin"));
    let shared_bytes = b"shared-smart-sync-payload";
    let shared_sha = hash_bytes(shared_bytes);
    let src_file = dir.path().join("seed.bin");
    std::fs::write(&src_file, shared_bytes).unwrap();

    // Two deduplicated paths sharing the same SHA-256 + one unpersisted placeholder (msg_id = 0).
    drive
        .upsert_file_reference(
            FileReference::new(
                "/FolderA/pinned.bin",
                shared_bytes.len() as u64,
                1_000,
                Some(shared_sha.clone()),
                501,
                "f501",
                None,
            )
            .unwrap(),
        )
        .unwrap();
    drive
        .upsert_file_reference(
            FileReference::new(
                "/FolderB/duplicate.bin",
                shared_bytes.len() as u64,
                1_000,
                Some(shared_sha.clone()),
                501,
                "f501",
                None,
            )
            .unwrap(),
        )
        .unwrap();
    drive
        .upsert_file_reference(
            FileReference::new(
                "/FolderB/unpersisted.bin",
                12,
                1_000,
                None,
                0,
                "pending",
                None,
            )
            .unwrap(),
        )
        .unwrap();

    // Seed Content Cache via vfs_link_dedup_file, then pin /FolderA recursively.
    drive
        .vfs_link_dedup_file(
            "/FolderA/pinned.bin",
            &src_file,
            &shared_sha,
            shared_bytes.len() as u64,
            1_000,
        )
        .unwrap();
    assert_eq!(drive.pin_to_device_recursive("/FolderA").unwrap(), 1);
    assert!(drive.is_pinned("/FolderA/pinned.bin").unwrap());
    assert!(!drive.is_pinned("/FolderB/duplicate.bin").unwrap());

    // Pinning an unpersisted non-empty VFS placeholder (msg_id == 0) must fail cleanly.
    assert!(drive.pin_to_device("/FolderB/unpersisted.bin").is_err());

    // Freeing the unpinned duplicate /FolderB/duplicate.bin must NOT unpin or evict /FolderA/pinned.bin!
    assert!(!drive.free_up_space("/FolderB/duplicate.bin").unwrap());
    assert!(drive.is_pinned("/FolderA/pinned.bin").unwrap());

    // Once /FolderA itself is freed, the shared cache entry is reclaimed.
    assert_eq!(drive.free_up_space_recursive("/FolderA").unwrap(), 1);
    assert!(!drive.is_pinned("/FolderA/pinned.bin").unwrap());
}
