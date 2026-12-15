//! [`RoutingFs`]: the app's `Fs`. Remote URLs (`sftp://`, `http(s)://`, `mtp://`, and ARC Drive
//! `tg://`) go to [`Remotes`], everything else to the local file system. Remote folders are not
//! watched (no OS change notifications over remote protocols); Arke relists them after its own
//! changes and on F5.

use std::io;
use std::path::Path;
use std::sync::Arc;

use arke_core::Entry;
use arke_core::fs::{ChangeCallback, DirIter, Fs, WatchCallback};
use arke_core::remote::RemoteUrl;

use crate::hub::Remotes;

/// Local or remote, by path.
pub struct RoutingFs {
    local: Arc<dyn Fs>,
    remotes: Arc<Remotes>,
}

impl RoutingFs {
    /// Routes remote URLs to `remotes` and the rest to `local`.
    pub fn new(local: Arc<dyn Fs>, remotes: Arc<Remotes>) -> Self {
        Self { local, remotes }
    }
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "not available on remote locations",
    )
}

impl Fs for RoutingFs {
    fn read_dir(&self, path: &Path) -> io::Result<DirIter> {
        match RemoteUrl::from_path(path) {
            Some(url) => {
                let entries = self.remotes.list(&url)?;
                Ok(Box::new(entries.into_iter().map(Ok)))
            }
            None => self.local.read_dir(path),
        }
    }

    fn stat(&self, path: &Path) -> io::Result<Entry> {
        match RemoteUrl::from_path(path) {
            Some(url) => Ok(self.remotes.stat(&url)?),
            None => self.local.stat(path),
        }
    }

    /// Remote listings carry the names as they are; only local items can be found under another
    /// spelling (#310).
    fn listed_name(&self, path: &Path) -> Option<String> {
        if RemoteUrl::from_path(path).is_some() {
            return None;
        }
        self.local.listed_name(path)
    }

    /// A server may tell `Docs` from `docs` (as `arke_core::path::key` has it), so remote names
    /// match as written.
    fn folds_case(&self, folder: &Path) -> bool {
        RemoteUrl::from_path(folder).is_none() && self.local.folds_case(folder)
    }

    fn watch(&self, path: &Path, on_event: WatchCallback) -> io::Result<Box<dyn Send>> {
        if RemoteUrl::from_path(path).is_some() {
            return Err(unsupported());
        }
        self.local.watch(path, on_event)
    }

    fn watch_tree(&self, path: &Path, on_event: WatchCallback) -> io::Result<Box<dyn Send>> {
        if RemoteUrl::from_path(path).is_some() {
            return Err(unsupported());
        }
        self.local.watch_tree(path, on_event)
    }

    fn watch_changes(&self, path: &Path, on_change: ChangeCallback) -> io::Result<Box<dyn Send>> {
        if RemoteUrl::from_path(path).is_some() {
            return Err(unsupported());
        }
        self.local.watch_changes(path, on_change)
    }

    fn read(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        match RemoteUrl::from_path(path) {
            Some(url) => Ok(self.remotes.read(&url, max_len)?),
            None => self.local.read(path, max_len),
        }
    }

    fn read_head(&self, path: &Path, len: u64) -> io::Result<Vec<u8>> {
        match RemoteUrl::from_path(path) {
            Some(url) => Ok(self.remotes.read_head(&url, len)?),
            None => self.local.read_head(path, len),
        }
    }

    fn read_link(&self, path: &Path) -> io::Result<std::path::PathBuf> {
        if RemoteUrl::from_path(path).is_some() {
            return Err(unsupported());
        }
        self.local.read_link(path)
    }

    fn open(&self, path: &Path) -> io::Result<Box<dyn arke_core::fs::ReadSeek>> {
        match RemoteUrl::from_path(path) {
            Some(url) => {
                let local = self.remotes.fetch(&url, crate::hub::PREVIEW_MAX)?;
                Ok(Box::new(io::BufReader::new(std::fs::File::open(local)?)))
            }
            None => self.local.open(path),
        }
    }

    fn open_sequential(&self, path: &Path) -> io::Result<Box<dyn arke_core::fs::ReadSeek>> {
        match RemoteUrl::from_path(path) {
            Some(_) => self.open(path),
            None => self.local.open_sequential(path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arke_core::EntryKind;
    use arke_core::fake::FakeFs;

    /// A transport that is never used: these tests touch no network.
    struct NoHttp;

    impl crate::dav::Transport for NoHttp {
        fn send(
            &self,
            _: crate::dav::Request<'_>,
            _: &mut dyn std::io::Write,
            _: crate::dav::Progress<'_>,
        ) -> crate::RemoteResult<u16> {
            Err(crate::RemoteError::Server("no http".into()))
        }
    }

    /// The name a local item is listed under reaches the folder watch through the router, so a
    /// change named in another spelling (a case-only rename, a short 8.3 name) leaves one item.
    #[test]
    fn listed_names_of_local_items_pass_through() {
        let local = FakeFs::new();
        let dir = Path::new(r"C:\w");
        local.insert_dir(
            dir,
            vec![Entry::new("Report.txt", EntryKind::File, 1, None, 0)],
        );
        let remotes = Remotes::new(crate::RemotesConfig {
            known_hosts: None,
            cache_dir: std::env::temp_dir().join(format!("arke-routing-{}", std::process::id())),
            secrets: Arc::new(crate::creds::NoSecrets),
            transport: Arc::new(NoHttp),
            portable: Arc::new(crate::mtp::NoDevices),
        });
        let fs = RoutingFs::new(local, remotes);
        assert_eq!(
            fs.listed_name(&dir.join("report.txt")).as_deref(),
            Some("Report.txt")
        );
        assert_eq!(fs.listed_name(&dir.join("Report.txt")), None);
        assert_eq!(
            fs.listed_name(Path::new("http://u@10.0.0.5/files/a.txt")),
            None
        );
    }

    fn tg_hello_doc_message(chat_id: i64, msg_id: i64, size: u64) -> serde_json::Value {
        serde_json::json!({
            "@type": "message",
            "id": msg_id,
            "chat_id": chat_id,
            "date": 1_760_000_000,
            "content": {
                "@type": "messageDocument",
                "document": {
                    "@type": "document",
                    "file_name": "hello.txt",
                    "mime_type": "text/plain",
                    "document": {
                        "@type": "file",
                        "id": 1,
                        "size": size,
                        "expected_size": size,
                        "local": { "path": "", "is_downloading_active": false, "is_downloading_completed": false, "downloaded_size": 0 },
                        "remote": { "id": "rem_9001", "unique_id": "u_9001", "is_uploading_active": false, "is_uploading_completed": true, "uploaded_size": size }
                    }
                }
            }
        })
    }

    fn make_signed_in_routing_drive(
        mock: &Arc<crate::tg_ffi::MockTdJson>,
        dir: std::path::PathBuf,
    ) -> Arc<crate::tg::TelegramDrive> {
        use serde_json::json;
        let mut cfg = crate::tg::TelegramDriveConfig::new(dir);
        cfg.sleep_on_flood_wait = false;
        let drive = Arc::new(
            crate::tg::TelegramDrive::with_transport(
                Arc::clone(mock) as Arc<dyn crate::tg_ffi::TdJsonTransport>,
                crate::tg_ffi::TdClientConfig {
                    request_timeout: std::time::Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                cfg,
            )
            .unwrap(),
        );
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateReady" }
        }));
        mock.push_response(
            "getMe",
            json!({
                "@type": "user", "id": 1, "first_name": "T", "last_name": "",
                "usernames": { "active_usernames": ["t"] },
                "phone_number": "+1", "is_premium": false
            }),
        );
        drive.poll_auth_state(0.01).unwrap();
        drive
    }

    #[test]
    fn telegram_drive_urls_route_through_routing_fs() {
        use std::io::Read as _;

        use serde_json::json;

        use crate::tg_ffi::MockTdJson;

        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockTdJson::new());
        let drive = make_signed_in_routing_drive(&mock, tmp.path().join("acct_routing"));

        let remotes = Remotes::with_telegram(
            crate::RemotesConfig {
                known_hosts: None,
                cache_dir: tmp.path().join("hub_cache"),
                secrets: Arc::new(crate::creds::NoSecrets),
                transport: Arc::new(NoHttp),
                portable: Arc::new(crate::mtp::NoDevices),
            },
            Arc::clone(&drive),
        );
        assert!(remotes.telegram().is_some());

        let payload = b"hello from routing";
        mock.push_response("getChats", json!({ "@type": "chats", "chat_ids": [] }));
        mock.push_response(
            "createNewSupergroupChat",
            json!({
                "@type": "chat",
                "id": -1004242,
                "title": "ARC Drive",
                "type": { "@type": "chatTypeSupergroup", "supergroup_id": 4242, "is_channel": true }
            }),
        );
        mock.push_response(
            "sendMessage",
            tg_hello_doc_message(-1004242, 9001, payload.len() as u64),
        );

        let file_url = RemoteUrl::from_path(Path::new("tg://drive/Notes/hello.txt")).unwrap();
        remotes
            .upload_file(
                Path::new("hello.txt"),
                &file_url,
                &mut &payload[..],
                payload.len() as u64,
                &crate::NoProgress,
            )
            .unwrap();

        let fs = RoutingFs::new(FakeFs::new(), Arc::clone(&remotes));
        drive.set_online(false);

        let root_items: Vec<Entry> = fs
            .read_dir(Path::new("tg://drive"))
            .unwrap()
            .collect::<io::Result<_>>()
            .unwrap();
        assert_eq!(root_items.len(), 1);
        assert_eq!(&*root_items[0].name, "Notes");

        let stat = fs.stat(Path::new("tg://drive/Notes/hello.txt")).unwrap();
        assert_eq!(stat.kind, EntryKind::File);
        assert_eq!(stat.size, payload.len() as u64);
        assert_eq!(
            fs.read_head(Path::new("tg://drive/Notes/hello.txt"), 5)
                .unwrap(),
            b"hello"
        );
        assert_eq!(
            fs.read(Path::new("tg://drive/Notes/hello.txt"), 1024)
                .unwrap(),
            payload
        );

        let mut opened = fs.open(Path::new("tg://drive/Notes/hello.txt")).unwrap();
        let mut buf = Vec::new();
        opened.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, payload);

        assert!(!fs.folds_case(Path::new("tg://drive/Notes")));
        assert_eq!(
            fs.listed_name(Path::new("tg://drive/Notes/hello.txt")),
            None
        );
        assert_eq!(
            fs.watch(Path::new("tg://drive"), Box::new(|_| {}))
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::Unsupported)
        );
    }
}
