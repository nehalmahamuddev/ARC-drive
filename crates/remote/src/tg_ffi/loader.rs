//! Dynamic runtime loader for TDLib's `tdjson` shared library (ADR-0004).
//!
//! All `unsafe` FFI operations in the Telegram client live inside this module. Every `unsafe`
//! block performs strictly one unsafe operation and carries a `// SAFETY:` justification.

use std::ffi::{CStr, CString, OsStr, c_char, c_double, c_int};
use std::path::{Path, PathBuf};

use libloading::Library;
use parking_lot::Mutex;

use crate::tg_ffi::error::{TdError, TdResult};
use crate::tg_ffi::transport::{ClientId, TdJsonTransport};

/// Platform-specific shared library filename for TDLib's JSON interface.
#[cfg(windows)]
pub const TDJSON_LIB_NAME: &str = "tdjson.dll";

/// Platform-specific shared library filename for TDLib's JSON interface.
#[cfg(target_os = "macos")]
pub const TDJSON_LIB_NAME: &str = "libtdjson.dylib";

/// Platform-specific shared library filename for TDLib's JSON interface.
#[cfg(all(not(windows), not(target_os = "macos")))]
pub const TDJSON_LIB_NAME: &str = "libtdjson.so";

type TdCreateClientIdFn = unsafe extern "C" fn() -> c_int;
type TdSendFn = unsafe extern "C" fn(c_int, *const c_char);
type TdReceiveFn = unsafe extern "C" fn(c_double) -> *const c_char;
type TdExecuteFn = unsafe extern "C" fn(*const c_char) -> *const c_char;

/// Configuration controlling where [`DynamicTdJson`] searches for the `tdjson` shared library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdLibSearchConfig {
    /// Optional explicit library file path or directory containing [`TDJSON_LIB_NAME`].
    pub configured_path: Option<PathBuf>,
    /// Whether to look in the directory containing the running executable.
    pub search_exe_dir: bool,
    /// Additional directories (or explicit file paths) searched after the executable directory and
    /// before falling back to the OS dynamic loader search path (`PATH` / `LD_LIBRARY_PATH`),
    /// such as the managed per-user runtime directory (`%LOCALAPPDATA%\ARC Drive\tdlib`) or
    /// standard installation folders.
    pub extra_search_dirs: Vec<PathBuf>,
    /// Whether to fall back to the OS dynamic loader search path (`PATH` / `LD_LIBRARY_PATH`).
    pub search_system_path: bool,
}

impl Default for TdLibSearchConfig {
    fn default() -> Self {
        Self {
            configured_path: None,
            search_exe_dir: true,
            extra_search_dirs: Vec::new(),
            search_system_path: true,
        }
    }
}

impl TdLibSearchConfig {
    /// Creates the standard ADR-0004 search order: optional configured path, executable directory,
    /// and system `PATH`.
    pub const fn with_configured_path(configured_path: Option<PathBuf>) -> Self {
        Self {
            configured_path,
            search_exe_dir: true,
            extra_search_dirs: Vec::new(),
            search_system_path: true,
        }
    }

    /// Attaches additional fallback directories (such as a managed app runtime folder or standard
    /// installation directory) searched after the executable directory and before system `PATH`.
    #[must_use]
    pub fn with_extra_search_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.extra_search_dirs = dirs;
        self
    }

    /// Creates a config that searches only the given explicit path (useful for deterministic tests
    /// and strict custom deployments).
    pub fn explicit_only(path: impl Into<PathBuf>) -> Self {
        Self {
            configured_path: Some(path.into()),
            search_exe_dir: false,
            extra_search_dirs: Vec::new(),
            search_system_path: false,
        }
    }

    /// Computes the ordered, deduplicated list of library paths to try loading.
    ///
    /// Order:
    /// 1. Explicit `configured_path` (if set; if it is an existing directory, joins
    ///    [`TDJSON_LIB_NAME`]).
    /// 2. Executable directory + [`TDJSON_LIB_NAME`] (if `search_exe_dir` is `true`).
    /// 3. Each directory in `extra_search_dirs` + [`TDJSON_LIB_NAME`].
    /// 4. Bare [`TDJSON_LIB_NAME`] for OS `PATH` resolution (if `search_system_path` is `true`).
    pub fn candidate_paths(&self, exe_dir: Option<&Path>) -> Vec<PathBuf> {
        let mut candidates = Vec::new();

        if let Some(configured) = &self.configured_path {
            let path = if configured.is_dir() {
                configured.join(TDJSON_LIB_NAME)
            } else {
                configured.clone()
            };
            push_unique(&mut candidates, path);
        }

        if self.search_exe_dir
            && let Some(dir) = exe_dir
        {
            push_unique(&mut candidates, dir.join(TDJSON_LIB_NAME));
        }

        for dir in &self.extra_search_dirs {
            let path = if dir
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(TDJSON_LIB_NAME))
            {
                dir.clone()
            } else {
                dir.join(TDJSON_LIB_NAME)
            };
            push_unique(&mut candidates, path);
        }

        if self.search_system_path {
            push_unique(&mut candidates, PathBuf::from(TDJSON_LIB_NAME));
        }

        candidates
    }
}

fn push_unique(list: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !list.iter().any(|existing| existing == &candidate) {
        list.push(candidate);
    }
}

struct TdJsonSymbols {
    create_client_id: TdCreateClientIdFn,
    send: TdSendFn,
    receive: TdReceiveFn,
    execute: TdExecuteFn,
}

/// Dynamically loaded TDLib JSON shared library (`tdjson.dll` / `libtdjson.so` / `libtdjson.dylib`).
pub struct DynamicTdJson {
    /// Loaded OS library handle; kept alive for the entire lifetime of `symbols`.
    _library: Library,
    /// Path from which the library was successfully loaded.
    loaded_from: PathBuf,
    /// Resolved C function pointers into `_library`.
    symbols: TdJsonSymbols,
    /// Serializes calls to `td_receive`, which TDLib documents must not be invoked concurrently
    /// from multiple threads.
    receive_lock: Mutex<()>,
}

impl std::fmt::Debug for DynamicTdJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicTdJson")
            .field("loaded_from", &self.loaded_from)
            .finish_non_exhaustive()
    }
}

impl DynamicTdJson {
    /// Loads TDLib using the default ADR-0004 search order (executable dir, then `PATH`).
    pub fn load_default() -> TdResult<Self> {
        Self::load(&TdLibSearchConfig::default())
    }

    /// Loads TDLib using the provided [`TdLibSearchConfig`].
    pub fn load(config: &TdLibSearchConfig) -> TdResult<Self> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf));
        let candidates = config.candidate_paths(exe_dir.as_deref());
        Self::load_from_candidates(&candidates)
    }

    /// Attempts to load TDLib from each path in `candidates` in order.
    pub fn load_from_candidates(candidates: &[PathBuf]) -> TdResult<Self> {
        let mut errors = Vec::new();

        for candidate in candidates {
            match load_library(candidate.as_os_str()) {
                Ok(library) => {
                    let symbols = resolve_symbols(&library)?;
                    return Ok(Self {
                        _library: library,
                        loaded_from: candidate.clone(),
                        symbols,
                        receive_lock: Mutex::new(()),
                    });
                }
                Err(err) => {
                    errors.push(format!("{}: {err}", candidate.display()));
                }
            }
        }

        let searched_display = if candidates.is_empty() {
            "<none>".to_owned()
        } else {
            candidates
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };

        let details = if errors.is_empty() {
            "no candidate paths were configured".to_owned()
        } else {
            errors.join("; ")
        };

        Err(TdError::LibraryNotFound {
            library_name: TDJSON_LIB_NAME,
            searched: candidates.to_vec(),
            searched_display,
            details,
        })
    }

    /// Returns the path from which the shared library was loaded.
    pub fn loaded_from(&self) -> &Path {
        &self.loaded_from
    }
}

fn load_library(path: &OsStr) -> Result<Library, libloading::Error> {
    // SAFETY: Loading a dynamic library executes its OS entry point (such as `DllMain` on
    // Windows). Per ADR-0004, we load only the TDLib `tdjson` shared library from an explicitly
    // configured path, the executable directory, or the standard OS search path.
    unsafe { Library::new(path) }
}

/// Resolves a single exported C symbol from `library` and copies out its function pointer.
///
/// # Safety
///
/// `T` must match the exact C ABI signature of `symbol_name` exported by `library`, and the
/// caller must ensure `library` stays loaded for as long as the returned function pointer may be
/// invoked.
unsafe fn load_symbol<T: Copy>(
    library: &Library,
    symbol_name: &'static [u8],
    display_name: &'static str,
) -> TdResult<T> {
    // SAFETY: The caller guarantees `T` matches the exported C ABI of `symbol_name`, and `library`
    // remains alive for the lifetime of the copied function pointer.
    let symbol: libloading::Symbol<'_, T> =
        unsafe { library.get(symbol_name) }.map_err(|err| TdError::SymbolNotFound {
            symbol: display_name,
            details: err.to_string(),
        })?;
    Ok(*symbol)
}

fn resolve_symbols(library: &Library) -> TdResult<TdJsonSymbols> {
    // SAFETY: TDLib exports `int td_create_client_id(void)` with C ABI, and `library` will be
    // stored alongside the returned function pointer in `DynamicTdJson`.
    let create_client_id = unsafe {
        load_symbol::<TdCreateClientIdFn>(library, b"td_create_client_id\0", "td_create_client_id")
    }?;

    // SAFETY: TDLib exports `void td_send(int, const char *)` with C ABI, and `library` will be
    // stored alongside the returned function pointer in `DynamicTdJson`.
    let send = unsafe { load_symbol::<TdSendFn>(library, b"td_send\0", "td_send") }?;

    // SAFETY: TDLib exports `const char *td_receive(double)` with C ABI, and `library` will be
    // stored alongside the returned function pointer in `DynamicTdJson`.
    let receive = unsafe { load_symbol::<TdReceiveFn>(library, b"td_receive\0", "td_receive") }?;

    // SAFETY: TDLib exports `const char *td_execute(const char *)` with C ABI, and `library` will
    // be stored alongside the returned function pointer in `DynamicTdJson`.
    let execute = unsafe { load_symbol::<TdExecuteFn>(library, b"td_execute\0", "td_execute") }?;

    Ok(TdJsonSymbols {
        create_client_id,
        send,
        receive,
        execute,
    })
}

impl TdJsonTransport for DynamicTdJson {
    fn create_client_id(&self) -> TdResult<ClientId> {
        // SAFETY: `td_create_client_id` was resolved from `self._library` (which is still loaded)
        // with TDLib's documented C ABI and is thread-safe.
        let id = unsafe { (self.symbols.create_client_id)() };
        Ok(id)
    }

    fn send(&self, client_id: ClientId, request_json: &str) -> TdResult<()> {
        let c_request = CString::new(request_json).map_err(|err| {
            TdError::InvalidRequest(format!("TDLib request contains embedded NUL byte: {err}"))
        })?;
        let req_ptr = c_request.as_ptr();
        // SAFETY: `req_ptr` points to a valid NUL-terminated UTF-8 C string alive for the duration
        // of the call; TDLib's `td_send` copies the payload and is documented as thread-safe.
        unsafe { (self.symbols.send)(client_id, req_ptr) };
        Ok(())
    }

    fn receive(&self, timeout_secs: f64) -> TdResult<Option<String>> {
        let timeout = if timeout_secs.is_finite() && timeout_secs >= 0.0 {
            timeout_secs
        } else {
            0.0
        };
        let guard = self.receive_lock.lock();
        // SAFETY: `self.receive_lock` ensures `td_receive` is never called concurrently from two
        // threads as required by TDLib's `td_json_client.h`, and `self._library` remains loaded.
        let resp_ptr = unsafe { (self.symbols.receive)(timeout) };
        if resp_ptr.is_null() {
            drop(guard);
            return Ok(None);
        }
        // SAFETY: TDLib guarantees non-NULL pointers returned by `td_receive` point to valid
        // NUL-terminated UTF-8 C strings until the next `td_receive` call; we copy immediately
        // before releasing `self.receive_lock`.
        let c_str = unsafe { CStr::from_ptr(resp_ptr) };
        let owned = c_str.to_string_lossy().into_owned();
        drop(guard);
        Ok(Some(owned))
    }

    fn execute(&self, request_json: &str) -> TdResult<Option<String>> {
        let c_request = CString::new(request_json).map_err(|err| {
            TdError::InvalidRequest(format!("TDLib execute request contains NUL byte: {err}"))
        })?;
        let req_ptr = c_request.as_ptr();
        // SAFETY: `req_ptr` points to a valid NUL-terminated UTF-8 C string alive for the duration
        // of this call, and TDLib's `td_execute` is documented as thread-safe.
        let resp_ptr = unsafe { (self.symbols.execute)(req_ptr) };
        if resp_ptr.is_null() {
            return Ok(None);
        }
        // SAFETY: TDLib guarantees non-NULL pointers returned by `td_execute` point to valid
        // NUL-terminated UTF-8 C strings on the calling thread until the next `td_execute` or
        // `td_receive` call; we copy it immediately before returning.
        let c_str = unsafe { CStr::from_ptr(resp_ptr) };
        Ok(Some(c_str.to_string_lossy().into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_library_name_matches_target_os() {
        #[cfg(windows)]
        assert_eq!(TDJSON_LIB_NAME, "tdjson.dll");
        #[cfg(target_os = "macos")]
        assert_eq!(TDJSON_LIB_NAME, "libtdjson.dylib");
        #[cfg(all(not(windows), not(target_os = "macos")))]
        assert_eq!(TDJSON_LIB_NAME, "libtdjson.so");
    }

    #[test]
    fn candidate_paths_follow_configured_exe_dir_then_path_order() {
        let temp = tempfile::tempdir().unwrap();
        let custom_dir = temp.path().join("custom");
        std::fs::create_dir_all(&custom_dir).unwrap();
        let exe_dir = temp.path().join("bin");

        let config = TdLibSearchConfig::with_configured_path(Some(custom_dir.clone()));
        let paths = config.candidate_paths(Some(&exe_dir));

        assert_eq!(
            paths,
            vec![
                custom_dir.join(TDJSON_LIB_NAME),
                exe_dir.join(TDJSON_LIB_NAME),
                PathBuf::from(TDJSON_LIB_NAME),
            ]
        );
    }

    #[test]
    fn candidate_paths_deduplicate_when_configured_matches_exe_dir() {
        let temp = tempfile::tempdir().unwrap();
        let exe_dir = temp.path();

        let config = TdLibSearchConfig::with_configured_path(Some(exe_dir.to_path_buf()));
        let paths = config.candidate_paths(Some(exe_dir));

        assert_eq!(
            paths,
            vec![
                exe_dir.join(TDJSON_LIB_NAME),
                PathBuf::from(TDJSON_LIB_NAME),
            ]
        );
    }

    #[test]
    fn missing_library_returns_clear_typed_error_with_searched_paths() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("nonexistent-tdjson-library.dll");
        let config = TdLibSearchConfig::explicit_only(&missing);

        let err = DynamicTdJson::load(&config).unwrap_err();
        match &err {
            TdError::LibraryNotFound {
                library_name,
                searched,
                details,
                ..
            } => {
                assert_eq!(*library_name, TDJSON_LIB_NAME);
                assert_eq!(searched, &[missing]);
                assert!(!details.is_empty());
            }
            other => panic!("expected LibraryNotFound, got {other:?}"),
        }

        let display = err.to_string();
        assert!(display.contains(TDJSON_LIB_NAME));
        assert!(display.contains("nonexistent-tdjson-library.dll"));
    }

    #[test]
    fn empty_candidates_returns_library_not_found() {
        let err = DynamicTdJson::load_from_candidates(&[]).unwrap_err();
        assert!(matches!(err, TdError::LibraryNotFound { .. }));
    }

    #[test]
    fn extra_search_dirs_run_after_exe_dir_and_before_system_path() {
        let temp = tempfile::tempdir().unwrap();
        let exe_dir = temp.path().join("exe");
        let managed = temp.path().join("managed");
        let install = temp.path().join("install");

        let config = TdLibSearchConfig::default().with_extra_search_dirs(vec![
            managed.clone(),
            exe_dir.clone(), // duplicate of exe_dir must be deduplicated
            install.clone(),
        ]);
        let paths = config.candidate_paths(Some(&exe_dir));

        assert_eq!(
            paths,
            vec![
                exe_dir.join(TDJSON_LIB_NAME),
                managed.join(TDJSON_LIB_NAME),
                install.join(TDJSON_LIB_NAME),
                PathBuf::from(TDJSON_LIB_NAME),
            ]
        );
    }
}
