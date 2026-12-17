//! Out-of-Process COM Surrogate and Windows Explorer Shell Extension registry registration.
//!
//! Registers all five COM classes (`4` icon overlay handlers + `1` context menu handler) under
//! `Software\Classes\CLSID\{...}` bound to a shared `AppID` with `DllSurrogate = ""` (so Windows
//! COM isolates the DLL out-of-process in `dllhost.exe`), wires `ShellIconOverlayIdentifiers` and
//! `ContextMenuHandlers` (`*`, `Directory`, `Directory\Background`), and records all CLSIDs under
//! `Shell Extensions\Approved`.
//!
//! All registry I/O flows through [`ShellRegistry`] so unit tests verify every key and clean
//! unregistration against [`InMemoryShellRegistry`] without mutating the host Windows Registry.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use thiserror::Error;

use crate::ids::{
    APPID_ARKE_SHELL_EXT, APPID_DESCRIPTION, CLSID_CONTEXT_MENU, CONTEXT_MENU_HANDLER_NAME,
    OverlayKind, all_com_classes,
};

/// Registry hive targeted by registration/unregistration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryHive {
    /// Per-user (`HKEY_CURRENT_USER`) registration (no Administrator elevation required).
    CurrentUser,
    /// Machine-wide (`HKEY_LOCAL_MACHINE`) registration (used by elevated installers).
    LocalMachine,
}

/// Parameters required to register `arke_shell_ext.dll` with Windows File Explorer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationConfig {
    /// Absolute path to `arke_shell_ext.dll`.
    pub dll_path: PathBuf,
    /// Absolute directory where the four overlay `.ico` files are stored.
    pub icon_dir: PathBuf,
    /// Target registry hive (`CurrentUser` or `LocalMachine`).
    pub hive: RegistryHive,
}

/// Typed error returned during Shell Extension registration or unregistration.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RegistrationError {
    /// Provided DLL path is not an absolute `.dll` path or contains invalid characters.
    #[error("invalid shell extension DLL path: {0}")]
    InvalidDllPath(String),
    /// Provided icon directory is not an absolute path.
    #[error("invalid shell extension icon directory: {0}")]
    InvalidIconDir(String),
    /// Attempted to touch a registry key outside the ARC Drive Shell Extension allowlist.
    #[error("refusing to touch non-allowlisted registry key: {0}")]
    OutsideAllowlist(String),
    /// Underlying Windows Registry API failure.
    #[error("registry error: {0}")]
    Registry(String),
}

/// Value name under `Software\Classes\AppID\{APPID_ARKE_SHELL_EXT}` storing the overlay icon dir.
pub const ICON_DIR_VALUE_NAME: &str = "IconDir";

/// Relative registry path for `AppID\{APPID_ARKE_SHELL_EXT}`.
pub fn appid_key_path() -> String {
    format!(r"Software\Classes\AppID\{APPID_ARKE_SHELL_EXT}")
}

/// Relative registry path for `CLSID\{clsid}`.
pub fn clsid_key_path(clsid: &str) -> String {
    format!(r"Software\Classes\CLSID\{clsid}")
}

/// Relative registry path for `ShellIconOverlayIdentifiers\<name>`.
pub fn overlay_identifier_key_path(kind: OverlayKind) -> String {
    format!(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\{}",
        kind.registry_name()
    )
}

/// Relative registry path for `Shell Extensions\Approved`.
pub const APPROVED_EXTENSIONS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";

/// Context menu handler registration key paths (`AllFilesystemObjects` for files, folders, and
/// mixed file+folder multi-selections, plus `Directory\Background` for folder empty-space clicks).
pub fn context_menu_key_paths() -> [String; 2] {
    [
        format!(
            r"Software\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\{CONTEXT_MENU_HANDLER_NAME}"
        ),
        format!(
            r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers\{CONTEXT_MENU_HANDLER_NAME}"
        ),
    ]
}

/// Registry abstraction implemented by [`Win32ShellRegistry`] in production and
/// [`InMemoryShellRegistry`] in unit tests.
pub trait ShellRegistry: Send + Sync {
    /// Creates `key` (and parent keys) if needed and writes a `REG_SZ` string value (`""` = default).
    fn set_sz(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
        data: &str,
    ) -> Result<(), RegistrationError>;

    /// Reads a `REG_SZ` value, returning `Ok(None)` if the key or value does not exist.
    fn get_sz(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
    ) -> Result<Option<String>, RegistrationError>;

    /// Deletes a single value from `key` (no-op if key or value is already missing).
    fn delete_value(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
    ) -> Result<(), RegistrationError>;

    /// Recursively deletes `key` and all of its subkeys (no-op if already missing).
    fn delete_key_tree(&self, hive: RegistryHive, key: &str) -> Result<(), RegistrationError>;

    /// Returns `true` if `key` currently exists under `hive`.
    fn key_exists(&self, hive: RegistryHive, key: &str) -> Result<bool, RegistrationError>;
}

/// Validates that `key` is strictly within the ARC Drive Shell Extension's own registry paths
/// (or the shared `Shell Extensions\Approved` key for single-value reads/writes).
pub fn is_allowlisted_key(key: &str) -> bool {
    if key.contains("..") {
        return false;
    }
    if key.eq_ignore_ascii_case(APPROVED_EXTENSIONS_KEY) {
        return true;
    }
    is_deletable_key_tree(key)
}

/// Validates that `key` is owned exclusively by ARC Drive and safe to pass to `RegDeleteTreeW`.
///
/// Explicitly excludes shared Windows system keys such as `Shell Extensions\Approved`.
pub fn is_deletable_key_tree(key: &str) -> bool {
    if key.contains("..") {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    let appid = appid_key_path().to_ascii_lowercase();
    if lower == appid || lower.starts_with(&format!(r"{appid}\")) {
        return true;
    }
    for (clsid, _) in all_com_classes() {
        let base = clsid_key_path(clsid).to_ascii_lowercase();
        if lower == base || lower.starts_with(&format!(r"{base}\")) {
            return true;
        }
    }
    for kind in OverlayKind::ALL {
        let base = overlay_identifier_key_path(kind).to_ascii_lowercase();
        if lower == base {
            return true;
        }
    }
    for ctx_key in context_menu_key_paths() {
        if lower == ctx_key.to_ascii_lowercase() {
            return true;
        }
    }
    false
}

/// Validates that `(key, value_name)` is permitted for value writes or deletions: on the shared
/// `Shell Extensions\Approved` key, ONLY ARC Drive's own CLSID values may be touched.
pub fn is_allowlisted_value(key: &str, value_name: &str) -> bool {
    if !is_allowlisted_key(key) {
        return false;
    }
    if key.eq_ignore_ascii_case(APPROVED_EXTENSIONS_KEY) {
        return all_com_classes()
            .iter()
            .any(|(clsid, _)| clsid.eq_ignore_ascii_case(value_name));
    }
    true
}

fn validate_config(cfg: &RegistrationConfig) -> Result<(String, String), RegistrationError> {
    let dll_str = cfg.dll_path.to_string_lossy().trim().to_owned();
    let is_dll = Path::new(&dll_str)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"));
    if !cfg.dll_path.is_absolute() || !is_dll || dll_str.contains(['"', '\0', '\r', '\n']) {
        return Err(RegistrationError::InvalidDllPath(dll_str));
    }
    let icon_str = cfg.icon_dir.to_string_lossy().trim().to_owned();
    if !cfg.icon_dir.is_absolute() || icon_str.contains(['"', '\0', '\r', '\n']) {
        return Err(RegistrationError::InvalidIconDir(icon_str));
    }
    Ok((dll_str, icon_str))
}

/// Registers the Out-of-Process COM Surrogate AppID, all five CLSIDs, all four Explorer status
/// icon overlays, and all three context menu handler hooks in `reg`.
pub fn register_shell_extension(
    reg: &dyn ShellRegistry,
    cfg: &RegistrationConfig,
) -> Result<(), RegistrationError> {
    let (dll_str, icon_str) = validate_config(cfg)?;
    let hive = cfg.hive;

    // 1. Out-of-Process COM Surrogate AppID (`DllSurrogate = ""` hosts the DLL inside dllhost.exe).
    let appid_key = appid_key_path();
    reg.set_sz(hive, &appid_key, "", APPID_DESCRIPTION)?;
    reg.set_sz(hive, &appid_key, "DllSurrogate", "")?;
    reg.set_sz(hive, &appid_key, ICON_DIR_VALUE_NAME, &icon_str)?;

    // 2. Five COM classes (4 overlays + 1 context menu), each bound to APPID_ARKE_SHELL_EXT.
    for (clsid, description) in all_com_classes() {
        let key = clsid_key_path(clsid);
        let inproc = format!(r"{key}\InprocServer32");
        reg.set_sz(hive, &key, "", description)?;
        reg.set_sz(hive, &key, "AppID", APPID_ARKE_SHELL_EXT)?;
        reg.set_sz(hive, &inproc, "", &dll_str)?;
        reg.set_sz(hive, &inproc, "ThreadingModel", "Apartment")?;
        reg.set_sz(hive, APPROVED_EXTENSIONS_KEY, clsid, description)?;
    }

    // 3. Four Windows Explorer status icon overlays in priority order.
    for kind in OverlayKind::ALL {
        let key = overlay_identifier_key_path(kind);
        reg.set_sz(hive, &key, "", kind.clsid())?;
    }

    // 4. Context menu handlers for files, folders, and folder backgrounds.
    for ctx_key in context_menu_key_paths() {
        reg.set_sz(hive, &ctx_key, "", CLSID_CONTEXT_MENU)?;
    }

    Ok(())
}

/// Cleanly removes all ARC Drive Shell Extension registry entries from `hive` (idempotent).
pub fn unregister_shell_extension(
    reg: &dyn ShellRegistry,
    hive: RegistryHive,
) -> Result<(), RegistrationError> {
    for ctx_key in context_menu_key_paths() {
        reg.delete_key_tree(hive, &ctx_key)?;
    }
    for kind in OverlayKind::ALL {
        reg.delete_key_tree(hive, &overlay_identifier_key_path(kind))?;
    }
    for (clsid, _) in all_com_classes() {
        reg.delete_value(hive, APPROVED_EXTENSIONS_KEY, clsid)?;
        reg.delete_key_tree(hive, &clsid_key_path(clsid))?;
    }
    reg.delete_key_tree(hive, &appid_key_path())?;
    Ok(())
}

/// Thread-safe in-memory [`ShellRegistry`] for isolated unit tests (zero host Registry writes).
#[derive(Default)]
pub struct InMemoryShellRegistry {
    state: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    keys: BTreeSet<(u8, String)>,
    values: BTreeMap<(u8, String, String), String>,
}

impl InMemoryShellRegistry {
    /// Creates an empty in-memory registry.
    pub fn new() -> Self {
        Self::default()
    }

    const fn hive_id(hive: RegistryHive) -> u8 {
        match hive {
            RegistryHive::CurrentUser => 0,
            RegistryHive::LocalMachine => 1,
        }
    }

    fn norm(s: &str) -> String {
        s.to_ascii_lowercase()
    }

    /// Returns the total number of stored keys across both hives (for clean-uninstall assertions).
    pub fn key_count(&self) -> usize {
        self.state.lock().keys.len()
    }

    /// Returns the total number of stored values across both hives.
    pub fn value_count(&self) -> usize {
        self.state.lock().values.len()
    }
}

impl ShellRegistry for InMemoryShellRegistry {
    fn set_sz(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
        data: &str,
    ) -> Result<(), RegistrationError> {
        if !is_allowlisted_value(key, value_name) {
            return Err(RegistrationError::OutsideAllowlist(format!(
                r"{key}\{value_name}"
            )));
        }
        let hid = Self::hive_id(hive);
        let norm_key = Self::norm(key);
        let norm_val = Self::norm(value_name);
        let mut guard = self.state.lock();
        guard.keys.insert((hid, norm_key.clone()));
        guard
            .values
            .insert((hid, norm_key, norm_val), data.to_owned());
        drop(guard);
        Ok(())
    }

    fn get_sz(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
    ) -> Result<Option<String>, RegistrationError> {
        if !is_allowlisted_key(key) {
            return Err(RegistrationError::OutsideAllowlist(key.to_owned()));
        }
        let hid = Self::hive_id(hive);
        let guard = self.state.lock();
        Ok(guard
            .values
            .get(&(hid, Self::norm(key), Self::norm(value_name)))
            .cloned())
    }

    fn delete_value(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
    ) -> Result<(), RegistrationError> {
        if !is_allowlisted_value(key, value_name) {
            return Err(RegistrationError::OutsideAllowlist(format!(
                r"{key}\{value_name}"
            )));
        }
        let hid = Self::hive_id(hive);
        self.state
            .lock()
            .values
            .remove(&(hid, Self::norm(key), Self::norm(value_name)));
        Ok(())
    }

    fn delete_key_tree(&self, hive: RegistryHive, key: &str) -> Result<(), RegistrationError> {
        if !is_deletable_key_tree(key) {
            return Err(RegistrationError::OutsideAllowlist(key.to_owned()));
        }
        let hid = Self::hive_id(hive);
        let norm_key = Self::norm(key);
        let prefix = format!(r"{norm_key}\");
        let mut guard = self.state.lock();
        guard
            .keys
            .retain(|(h, k)| *h != hid || (k != &norm_key && !k.starts_with(&prefix)));
        guard
            .values
            .retain(|(h, k, _), _| *h != hid || (k != &norm_key && !k.starts_with(&prefix)));
        drop(guard);
        Ok(())
    }

    fn key_exists(&self, hive: RegistryHive, key: &str) -> Result<bool, RegistrationError> {
        if !is_allowlisted_key(key) {
            return Err(RegistrationError::OutsideAllowlist(key.to_owned()));
        }
        let hid = Self::hive_id(hive);
        Ok(self.state.lock().keys.contains(&(hid, Self::norm(key))))
    }
}

/// Real Win32 Registry implementation of [`ShellRegistry`] gated by [`is_allowlisted_key`].
#[cfg(windows)]
pub struct Win32ShellRegistry;

#[cfg(windows)]
impl Win32ShellRegistry {
    const fn root_hkey(hive: RegistryHive) -> windows::Win32::System::Registry::HKEY {
        match hive {
            RegistryHive::CurrentUser => windows::Win32::System::Registry::HKEY_CURRENT_USER,
            RegistryHive::LocalMachine => windows::Win32::System::Registry::HKEY_LOCAL_MACHINE,
        }
    }
}

#[cfg(windows)]
impl ShellRegistry for Win32ShellRegistry {
    fn set_sz(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
        data: &str,
    ) -> Result<(), RegistrationError> {
        use arke_core::wide;
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            HKEY, KEY_WRITE, REG_OPEN_CREATE_OPTIONS, REG_SZ, RegCreateKeyExW, RegSetValueExW,
        };
        use windows::core::{Owned, PCWSTR};

        if !is_allowlisted_value(key, value_name) {
            return Err(RegistrationError::OutsideAllowlist(format!(
                r"{key}\{value_name}"
            )));
        }
        let wide_key = wide(key);
        let mut handle = HKEY::default();
        // SAFETY: wide_key is NUL-terminated; handle is a valid out pointer.
        let status = unsafe {
            RegCreateKeyExW(
                Self::root_hkey(hive),
                PCWSTR(wide_key.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPEN_CREATE_OPTIONS(0),
                KEY_WRITE,
                None,
                &raw mut handle,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(RegistrationError::Registry(format!(
                "RegCreateKeyExW({key}) failed: error {}",
                status.0
            )));
        }
        // SAFETY: RegCreateKeyExW returned a newly opened HKEY owned exclusively by `owned`.
        let owned = unsafe { Owned::new(handle) };
        let wide_val = wide(value_name);
        let wide_data = wide(data);
        let bytes: Vec<u8> = wide_data.iter().flat_map(|u| u.to_le_bytes()).collect();
        // SAFETY: owned is a valid open HKEY; wide_val is NUL-terminated; bytes holds UTF-16LE + NUL.
        let write_status = unsafe {
            RegSetValueExW(
                *owned,
                PCWSTR(wide_val.as_ptr()),
                None,
                REG_SZ,
                Some(&bytes),
            )
        };
        if write_status != ERROR_SUCCESS {
            return Err(RegistrationError::Registry(format!(
                "RegSetValueExW({key}\\{value_name}) failed: error {}",
                write_status.0
            )));
        }
        Ok(())
    }

    fn get_sz(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
    ) -> Result<Option<String>, RegistrationError> {
        use arke_core::wide;
        use windows::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        };
        use windows::Win32::System::Registry::{
            HKEY, KEY_READ, REG_SZ, REG_VALUE_TYPE, RegOpenKeyExW, RegQueryValueExW,
        };
        use windows::core::{Owned, PCWSTR};

        if !is_allowlisted_key(key) {
            return Err(RegistrationError::OutsideAllowlist(key.to_owned()));
        }
        let wide_key = wide(key);
        let mut handle = HKEY::default();
        // SAFETY: wide_key is NUL-terminated; handle is a valid out pointer.
        let status = unsafe {
            RegOpenKeyExW(
                Self::root_hkey(hive),
                PCWSTR(wide_key.as_ptr()),
                None,
                KEY_READ,
                &raw mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(RegistrationError::Registry(format!(
                "RegOpenKeyExW({key}) failed: error {}",
                status.0
            )));
        }
        // SAFETY: RegOpenKeyExW returned a newly opened HKEY owned exclusively by `owned`.
        let owned = unsafe { Owned::new(handle) };
        let wide_val = wide(value_name);
        let mut kind = REG_VALUE_TYPE(0);
        let mut len = 0u32;
        // SAFETY: probes required buffer length with null data pointer.
        let q1 = unsafe {
            RegQueryValueExW(
                *owned,
                PCWSTR(wide_val.as_ptr()),
                None,
                Some(&raw mut kind),
                None,
                Some(&raw mut len),
            )
        };
        if q1 == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if q1 != ERROR_SUCCESS {
            return Err(RegistrationError::Registry(format!(
                "RegQueryValueExW({key}\\{value_name}) size query failed: error {}",
                q1.0
            )));
        }
        if kind != REG_SZ {
            return Ok(None);
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: buf has `len` writable bytes matching the queried value size.
        let q2 = unsafe {
            RegQueryValueExW(
                *owned,
                PCWSTR(wide_val.as_ptr()),
                None,
                Some(&raw mut kind),
                Some(buf.as_mut_ptr()),
                Some(&raw mut len),
            )
        };
        if q2 != ERROR_SUCCESS {
            return Err(RegistrationError::Registry(format!(
                "RegQueryValueExW({key}\\{value_name}) read failed: error {}",
                q2.0
            )));
        }
        buf.truncate(len as usize);
        let units: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        Ok(String::from_utf16(&units[..end]).ok())
    }

    fn delete_value(
        &self,
        hive: RegistryHive,
        key: &str,
        value_name: &str,
    ) -> Result<(), RegistrationError> {
        use arke_core::wide;
        use windows::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        };
        use windows::Win32::System::Registry::{HKEY, KEY_WRITE, RegDeleteValueW, RegOpenKeyExW};
        use windows::core::{Owned, PCWSTR};

        if !is_allowlisted_value(key, value_name) {
            return Err(RegistrationError::OutsideAllowlist(format!(
                r"{key}\{value_name}"
            )));
        }
        let wide_key = wide(key);
        let mut handle = HKEY::default();
        // SAFETY: wide_key is NUL-terminated; handle is a valid out pointer.
        let status = unsafe {
            RegOpenKeyExW(
                Self::root_hkey(hive),
                PCWSTR(wide_key.as_ptr()),
                None,
                KEY_WRITE,
                &raw mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        if status != ERROR_SUCCESS {
            return Err(RegistrationError::Registry(format!(
                "RegOpenKeyExW({key}) failed: error {}",
                status.0
            )));
        }
        // SAFETY: RegOpenKeyExW opened a new HKEY owned exclusively by `owned`.
        let owned = unsafe { Owned::new(handle) };
        let wide_val = wide(value_name);
        // SAFETY: owned is a valid HKEY; wide_val is NUL-terminated.
        let del = unsafe { RegDeleteValueW(*owned, PCWSTR(wide_val.as_ptr())) };
        if del == ERROR_SUCCESS || del == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(RegistrationError::Registry(format!(
                "RegDeleteValueW({key}\\{value_name}) failed: error {}",
                del.0
            )))
        }
    }

    fn delete_key_tree(&self, hive: RegistryHive, key: &str) -> Result<(), RegistrationError> {
        use arke_core::wide;
        use windows::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        };
        use windows::Win32::System::Registry::RegDeleteTreeW;
        use windows::core::PCWSTR;

        if !is_deletable_key_tree(key) {
            return Err(RegistrationError::OutsideAllowlist(key.to_owned()));
        }
        let wide_key = wide(key);
        // SAFETY: wide_key is NUL-terminated and strictly allowlisted to ARC Drive's own keys.
        let status = unsafe { RegDeleteTreeW(Self::root_hkey(hive), PCWSTR(wide_key.as_ptr())) };
        if status == ERROR_SUCCESS
            || status == ERROR_FILE_NOT_FOUND
            || status == ERROR_PATH_NOT_FOUND
        {
            Ok(())
        } else {
            Err(RegistrationError::Registry(format!(
                "RegDeleteTreeW({key}) failed: error {}",
                status.0
            )))
        }
    }

    fn key_exists(&self, hive: RegistryHive, key: &str) -> Result<bool, RegistrationError> {
        use arke_core::wide;
        use windows::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        };
        use windows::Win32::System::Registry::{HKEY, KEY_READ, RegOpenKeyExW};
        use windows::core::{Owned, PCWSTR};

        if !is_allowlisted_key(key) {
            return Err(RegistrationError::OutsideAllowlist(key.to_owned()));
        }
        let wide_key = wide(key);
        let mut handle = HKEY::default();
        // SAFETY: wide_key is NUL-terminated; handle is a valid out pointer.
        let status = unsafe {
            RegOpenKeyExW(
                Self::root_hkey(hive),
                PCWSTR(wide_key.as_ptr()),
                None,
                KEY_READ,
                &raw mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(false);
        }
        if status == ERROR_SUCCESS {
            // SAFETY: RegOpenKeyExW opened a new HKEY that is closed when dropped here.
            let _owned = unsafe { Owned::new(handle) };
            return Ok(true);
        }
        Err(RegistrationError::Registry(format!(
            "RegOpenKeyExW({key}) failed: error {}",
            status.0
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_paths() -> (PathBuf, PathBuf) {
        #[cfg(windows)]
        {
            (
                PathBuf::from(r"C:\Program Files\Arke\arke_shell_ext.dll"),
                PathBuf::from(r"C:\Program Files\Arke\shell-icons"),
            )
        }
        #[cfg(not(windows))]
        {
            (
                PathBuf::from("/opt/arke/arke_shell_ext.dll"),
                PathBuf::from("/opt/arke/shell-icons"),
            )
        }
    }

    #[test]
    fn registers_out_of_process_surrogate_overlays_context_menu_and_unregisters_cleanly()
    -> Result<(), RegistrationError> {
        let reg = InMemoryShellRegistry::new();
        let (dll_path, icon_dir) = sample_paths();
        let cfg = RegistrationConfig {
            dll_path: dll_path.clone(),
            icon_dir: icon_dir.clone(),
            hive: RegistryHive::CurrentUser,
        };
        register_shell_extension(&reg, &cfg)?;

        // Out-of-Process COM Surrogate AppID is configured with empty DllSurrogate.
        assert_eq!(
            reg.get_sz(RegistryHive::CurrentUser, &appid_key_path(), "DllSurrogate")?,
            Some(String::new())
        );
        assert_eq!(
            reg.get_sz(
                RegistryHive::CurrentUser,
                &appid_key_path(),
                ICON_DIR_VALUE_NAME
            )?,
            Some(icon_dir.to_string_lossy().into_owned())
        );

        // Every COM class binds to our AppID + DLL path + Apartment threading model + Approved list.
        for (clsid, desc) in all_com_classes() {
            let key = clsid_key_path(clsid);
            assert_eq!(
                reg.get_sz(RegistryHive::CurrentUser, &key, "AppID")?,
                Some(APPID_ARKE_SHELL_EXT.to_owned())
            );
            assert_eq!(
                reg.get_sz(
                    RegistryHive::CurrentUser,
                    &format!(r"{key}\InprocServer32"),
                    ""
                )?,
                Some(dll_path.to_string_lossy().into_owned())
            );
            assert_eq!(
                reg.get_sz(
                    RegistryHive::CurrentUser,
                    &format!(r"{key}\InprocServer32"),
                    "ThreadingModel"
                )?,
                Some("Apartment".to_owned())
            );
            assert_eq!(
                reg.get_sz(RegistryHive::CurrentUser, APPROVED_EXTENSIONS_KEY, clsid)?,
                Some(desc.to_owned())
            );
        }

        // Four overlays and AllFilesystemObjects + Directory\Background context menu handlers are wired.
        for kind in OverlayKind::ALL {
            assert_eq!(
                reg.get_sz(
                    RegistryHive::CurrentUser,
                    &overlay_identifier_key_path(kind),
                    ""
                )?,
                Some(kind.clsid().to_owned())
            );
        }
        let ctx_keys = context_menu_key_paths();
        assert!(ctx_keys[0].contains("AllFilesystemObjects"));
        for ctx_key in ctx_keys {
            assert_eq!(
                reg.get_sz(RegistryHive::CurrentUser, &ctx_key, "")?,
                Some(CLSID_CONTEXT_MENU.to_owned())
            );
        }

        // Clean idempotent unregistration removes every key and value we created.
        unregister_shell_extension(&reg, RegistryHive::CurrentUser)?;
        unregister_shell_extension(&reg, RegistryHive::CurrentUser)?;
        assert_eq!(reg.value_count(), 0);
        for (clsid, _) in all_com_classes() {
            assert!(!reg.key_exists(RegistryHive::CurrentUser, &clsid_key_path(clsid))?);
        }
        assert!(!reg.key_exists(RegistryHive::CurrentUser, &appid_key_path())?);
        Ok(())
    }

    #[test]
    fn rejects_invalid_paths_and_non_allowlisted_registry_keys() {
        let reg = InMemoryShellRegistry::new();
        let (_, icon_dir) = sample_paths();
        let bad_dll = RegistrationConfig {
            dll_path: PathBuf::from(r"relative\arke_shell_ext.dll"),
            icon_dir,
            hive: RegistryHive::CurrentUser,
        };
        assert!(matches!(
            register_shell_extension(&reg, &bad_dll),
            Err(RegistrationError::InvalidDllPath(_))
        ));
        assert!(matches!(
            reg.set_sz(
                RegistryHive::CurrentUser,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "Bad",
                "x"
            ),
            Err(RegistrationError::OutsideAllowlist(_))
        ));
        // Shared Windows Approved key must NEVER be deleted as a tree or written with foreign values.
        assert!(matches!(
            reg.delete_key_tree(RegistryHive::CurrentUser, APPROVED_EXTENSIONS_KEY),
            Err(RegistrationError::OutsideAllowlist(_))
        ));
        assert!(matches!(
            reg.set_sz(
                RegistryHive::CurrentUser,
                APPROVED_EXTENSIONS_KEY,
                "{00000000-0000-0000-0000-000000000000}",
                "Foreign"
            ),
            Err(RegistrationError::OutsideAllowlist(_))
        ));
    }
}
