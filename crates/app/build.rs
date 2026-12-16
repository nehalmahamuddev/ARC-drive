//! Build info and Windows resources.
//!
//! - Version, channel, commit and update source come from env vars set by `cargo xtask build`;
//!   unset means a dev build. `build_info.rs` reads them with `env!`.
//!   - `ARKE_VERSION`: full version (`0.2.0`, `0.2.0-rc.1`, `0.2.0-nightly.20261110`), defaults to
//!     the Cargo version
//!   - `ARKE_CHANNEL`: `stable`, `rc`, `nightly`; defaults to `dev`
//!   - `ARKE_COMMIT`: short commit hash; defaults to asking git
//!   - `ARKE_RELEASES_REPO`: GitHub repo with releases (`owner/name`); empty disables update checks
//! - Icon and file version info (`arke.rc` template). The icon is generated from SVG by
//!   `cargo run -p genicon`.

#![expect(
    clippy::panic,
    reason = "A failing build script should panic; cargo shows the message and stops"
)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn env_or(name: &str, default: impl FnOnce() -> String) -> String {
    println!("cargo:rerun-if-env-changed={name}");
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(default)
}

fn git_commit() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_default(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Copies a vendored Windows `tdjson.dll` (when present under `third_party/tdlib/win32-x64/`)
/// into Cargo's active profile target directory (`target/<profile>/tdjson.dll`) so `cargo run`
/// and packaged builds find TDLib beside `arke.exe` automatically without manual setup.
fn stage_windows_tdjson(manifest: &Path) {
    let vendor_dll = manifest.join("../../third_party/tdlib/win32-x64/tdjson.dll");
    if !vendor_dll.is_file() {
        return;
    }
    println!("cargo:rerun-if-changed={}", vendor_dll.display());
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        return;
    };
    let Some(profile_dir) = Path::new(&out_dir)
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .and_then(Path::parent)
    else {
        return;
    };
    let dest = profile_dir.join("tdjson.dll");
    let same_size = std::fs::metadata(&vendor_dll)
        .ok()
        .zip(std::fs::metadata(&dest).ok())
        .is_some_and(|(a, b)| a.len() == b.len());
    if !same_size {
        let _ = std::fs::copy(&vendor_dll, &dest);
    }
}

/// What's new in an RC or nightly build: its changes aren't in the changelogs yet, so the
/// pending changesets go into `OUT_DIR/pending_changesets.txt` (separated by a U+001E line) for
/// `whats_new.rs`. Stable and dev builds get an empty file.
fn pending_changesets(manifest: &std::path::Path, channel: &str) {
    let dir = manifest.join("../../.changeset");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut texts: Vec<(PathBuf, String)> = Vec::new();
    if matches!(channel, "rc" | "nightly")
        && let Ok(entries) = std::fs::read_dir(&dir)
    {
        for path in entries.flatten().map(|e| e.path()) {
            let changeset = path.extension().is_some_and(|e| e == "md")
                && path.file_name().is_some_and(|n| n != "README.md");
            if changeset && let Ok(text) = std::fs::read_to_string(&path) {
                texts.push((path, text));
            }
        }
    }
    texts.sort();
    let joined: Vec<String> = texts.into_iter().map(|(_, t)| t).collect();
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default());
    if let Err(e) = std::fs::write(
        out.join("pending_changesets.txt"),
        joined.join("\n\u{1e}\n"),
    ) {
        panic!("writing pending_changesets.txt: {e}");
    }
}

/// Writes `text`, compressed, to `OUT_DIR/name` for `texts.rs` to unpack.
fn pack(name: &str, text: &str) {
    use std::io::Write as _;
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default()).join(name);
    let packed = std::fs::File::create(&out).and_then(|file| {
        let mut encoder = flate2::write::ZlibEncoder::new(file, flate2::Compression::best());
        encoder.write_all(text.as_bytes())?;
        encoder.finish()
    });
    if let Err(e) = packed {
        panic!("writing {}: {e}", out.display());
    }
}

/// The changelogs and license texts, each compressed as its file name with `.z`.
fn pack_documents(root: &Path) {
    for name in [
        "CHANGELOG.md",
        "CHANGELOG.zh-TW.md",
        "CHANGELOG.zh-CN.md",
        "THIRD_PARTY_LICENSES.md",
    ] {
        let path = root.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
        pack(&format!("{name}.z"), &text);
    }
}

/// The interface texts of `locales/*.yml` for `texts.rs`: `keys.z` with every key, and for each
/// language a file with its texts in the same order (U+0001 for one it doesn't have), listed in
/// `languages.rs`. NUL separates them.
fn pack_interface_texts(manifest: &Path) {
    let dir = manifest.join("locales");
    println!("cargo:rerun-if-changed={}", dir.display());
    let languages = rust_i18n_support::load_locales(&dir.display().to_string(), |_| false);
    let keys: std::collections::BTreeSet<&str> = languages
        .values()
        .flat_map(|texts| texts.keys().map(String::as_str))
        .collect();
    assert!(!keys.is_empty(), "no texts in {}", dir.display());
    let joined = |texts: &mut dyn Iterator<Item = &str>| {
        let texts: Vec<&str> = texts.collect();
        assert!(
            texts.iter().all(|text| !text.contains('\0')),
            "a text in {} has a NUL in it",
            dir.display()
        );
        texts.join("\0")
    };
    pack("keys.z", &joined(&mut keys.iter().copied()));
    let mut code = String::from("&[\n");
    for (language, texts) in &languages {
        let name = format!("{language}.z");
        let mut texts = keys
            .iter()
            .map(|key| texts.get(*key).map_or("\u{1}", String::as_str));
        pack(&name, &joined(&mut texts));
        let _ = writeln!(
            code,
            "    ({language:?}, include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{name}\")) as &[u8]),"
        );
    }
    code.push_str("]\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default());
    if let Err(e) = std::fs::write(out.join("languages.rs"), code) {
        panic!("writing languages.rs: {e}");
    }
}

/// The highlights' pictures for What's new, built into the exe: the last released version with
/// highlights' in `assets/whats_new` (`cargo xtask version` puts them there), and for an RC or
/// nightly build
/// also its pending highlights' in `.changeset/media`. `OUT_DIR/whats_new_media.rs` lists them as
/// `(name, light WebP, dark WebP)` for `whats_new.rs` (`name.webp` and `name-dark.webp`).
fn whats_new_media(manifest: &Path, channel: &str) {
    let released = manifest.join("assets/whats_new");
    // A folder that doesn't exist would rerun the script on every build: then watch its parent.
    let watched = if released.is_dir() {
        released.clone()
    } else {
        manifest.join("assets")
    };
    println!("cargo:rerun-if-changed={}", watched.display());
    let mut dirs = vec![released];
    if matches!(channel, "rc" | "nightly") {
        // Watched with the changesets (`pending_changesets`).
        dirs.push(manifest.join("../../.changeset/media"));
    }
    let mut media: std::collections::BTreeMap<String, [Option<PathBuf>; 2]> =
        std::collections::BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for path in entries.flatten().map(|e| e.path()) {
            let Some(stem) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".webp"))
            else {
                continue;
            };
            let (name, slot) = stem.strip_suffix("-dark").map_or((stem, 0), |n| (n, 1));
            media.entry(name.to_owned()).or_default()[slot] = Some(path.clone());
        }
    }
    let bytes = |path: Option<&PathBuf>| {
        path.map_or_else(
            || "None".to_owned(),
            |p| {
                format!(
                    "Some(include_bytes!({:?}) as &[u8])",
                    p.display().to_string()
                )
            },
        )
    };
    let mut code = String::from("&[\n");
    for (name, [light, dark]) in &media {
        let _ = writeln!(
            code,
            "    ({name:?}, {}, {}),",
            bytes(light.as_ref()),
            bytes(dark.as_ref())
        );
    }
    code.push_str("]\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default());
    if let Err(e) = std::fs::write(out.join("whats_new_media.rs"), code) {
        panic!("writing whats_new_media.rs: {e}");
    }
}

/// DLLs that only the window (graphics, text, accessibility, networking, devices) needs are
/// loaded on first use instead of at start. A short-lived `arke.exe` that only hands a folder to
/// the running Arke (Win+E, opening a folder from another program, `--api`) then skips them.
/// A delayed load that fails is an exception that ends the process, so what is here must be
/// there or never called:
/// - Core DLLs every Windows has (graphics, text, window manager, common controls, crypto,
///   devices, shell properties, process and version info, multimedia): Windows can't run
///   without them.
///
/// Not `ws2_32.dll`: without LTO (dev and `release-fast` builds) the linker left the sockets
/// functions only the standard library imports (`select`, `getaddrinfo`, `freeaddrinfo`) out of
/// the delay-load name table, so their first call crashed (opening a mapped network drive).
/// - Optional ones that a stripped install can lack: `uiautomationcore.dll` (checked where GPUI
///   sets up accessibility, `third_party/gpui-pre-windows`), `winhttp.dll`, `mpr.dll`,
///   `netapi32.dll`, `cldapi.dll` and `rstrtmgr.dll`. Their callers ask
///   `win_dll::system_dll` first and turn the feature off when it is missing.
const DELAY_LOADED: &[&str] = &[
    "d3d11.dll",
    "dxgi.dll",
    "dcomp.dll",
    "dwrite.dll",
    "dwmapi.dll",
    "uiautomationcore.dll",
    "winhttp.dll",
    "winmm.dll",
    "setupapi.dll",
    "cfgmgr32.dll",
    "rstrtmgr.dll",
    "netapi32.dll",
    "mpr.dll",
    "cldapi.dll",
    "crypt32.dll",
    "secur32.dll",
    "comctl32.dll",
    "propsys.dll",
    "psapi.dll",
    "userenv.dll",
    "version.dll",
];

fn delay_load() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    for dll in DELAY_LOADED {
        println!("cargo:rustc-link-arg-bin=arc-drive=/DELAYLOAD:{dll}");
    }
    println!("cargo:rustc-link-arg-bin=arc-drive=delayimp.lib");
}

/// The checkout's git directory: `.git` itself, or in a linked worktree the folder its `.git` file
/// names (`gitdir: ...`), which holds that worktree's own HEAD. `None` outside a checkout (a source
/// archive).
fn git_dir(root: &Path) -> Option<PathBuf> {
    let dot = root.join(".git");
    if dot.is_dir() {
        return Some(dot);
    }
    let text = std::fs::read_to_string(&dot).ok()?;
    let dir = PathBuf::from(text.strip_prefix("gitdir:")?.trim());
    Some(if dir.is_absolute() {
        dir
    } else {
        root.join(dir)
    })
}

/// Where the branches are: the git directory itself, or for a linked worktree the main checkout's,
/// named by its `commondir` file.
fn common_dir(git: &Path) -> PathBuf {
    std::fs::read_to_string(git.join("commondir")).map_or_else(
        |_| git.to_path_buf(),
        |common| {
            let common = PathBuf::from(common.trim());
            if common.is_absolute() {
                common
            } else {
                git.join(common)
            }
        },
    )
}

fn main() {
    // Arke runs on Windows only for now: say so up front. On other systems the platform layer is
    // stand-ins that answer "unsupported" (`platform/unported.rs`), enough for CI to check that
    // shared code builds there, not for an app that works. `ARKE_UNPORTED=1` builds it anyway.
    println!("cargo:rerun-if-env-changed=ARKE_UNPORTED");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        && std::env::var_os("ARKE_UNPORTED").is_none()
    {
        println!(
            "cargo::error=Arke builds for Windows only for now. See \"Will there be a Linux or \
             macOS version?\" in the README: https://github.com/Koimsurai/Arke#faq"
        );
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let version = env_or("ARKE_VERSION", || {
        std::env::var("CARGO_PKG_VERSION").unwrap_or_default()
    });
    let channel = env_or("ARKE_CHANNEL", || "dev".into());
    let commit = env_or("ARKE_COMMIT", git_commit);
    let repo = env_or("ARKE_RELEASES_REPO", || {
        let release_toml = manifest.join("../../release.toml");
        println!("cargo:rerun-if-changed={}", release_toml.display());
        std::fs::read_to_string(&release_toml)
            .ok()
            .and_then(|text| {
                text.lines().find_map(|line| {
                    let line = line.trim();
                    let rest = line.strip_prefix("repo")?.trim().strip_prefix('=')?.trim();
                    Some(rest.trim_matches('"').to_owned())
                })
            })
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "nehalmahamuddev/ARC-drive".into())
    });
    println!("cargo:rustc-env=ARKE_VERSION={version}");
    println!("cargo:rustc-env=ARKE_CHANNEL={channel}");
    println!("cargo:rustc-env=ARKE_COMMIT={commit}");
    println!("cargo:rustc-env=ARKE_RELEASES_REPO={repo}");
    // Rerun on a new commit so dev builds don't show a stale hash. A path that doesn't exist would
    // rerun the script on every build, so outside a checkout nothing is watched.
    if let Some(git) = git_dir(&manifest.join("../..")) {
        println!("cargo:rerun-if-changed={}", git.join("HEAD").display());
        // On a branch a commit moves only that branch's ref. Watching every branch would rerun the
        // script whenever another worktree of the same repository commits.
        if let Some(branch) = std::fs::read_to_string(git.join("HEAD"))
            .ok()
            .and_then(|head| head.strip_prefix("ref:").map(|r| r.trim().to_owned()))
        {
            let common = common_dir(&git);
            let loose = common.join(&branch);
            let packed = common.join("packed-refs");
            if loose.exists() {
                println!("cargo:rerun-if-changed={}", loose.display());
            } else if packed.exists() {
                println!("cargo:rerun-if-changed={}", packed.display());
            }
        }
    }

    pending_changesets(&manifest, &channel);
    whats_new_media(&manifest, &channel);
    pack_documents(&manifest.join("../.."));
    pack_interface_texts(&manifest);
    delay_load();

    println!("cargo:rerun-if-changed=arke.rc");
    println!("cargo:rerun-if-changed=assets/brand/arke.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    stage_windows_tdjson(&manifest);
    // File versions are four numbers only: 0.2.0-rc.1 -> 0,2,0,0
    let numbers: Vec<u32> = version
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|n| n.parse().unwrap_or(0))
        .chain(std::iter::repeat(0))
        .take(4)
        .collect();
    let file_version = numbers
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let icon = manifest.join("assets/brand/arke.ico");
    let template = std::fs::read_to_string(manifest.join("arke.rc"))
        .unwrap_or_else(|err| panic!("cannot read arke.rc: {err}"));
    let rc = template
        .replace("@ICON@", &icon.display().to_string().replace('\\', "/"))
        .replace("@FILEVERSION@", &file_version)
        .replace("@VERSION@", &version);
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default()).join("arke.rc");
    std::fs::write(&out, rc).unwrap_or_else(|err| panic!("cannot write {}: {err}", out.display()));
    embed_resource::compile(&out, embed_resource::NONE)
        .manifest_optional()
        .unwrap_or_else(|err| panic!("cannot compile Windows resource arke.rc: {err}"));
}
