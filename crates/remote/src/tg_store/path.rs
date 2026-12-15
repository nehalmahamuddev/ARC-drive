//! Canonical virtual Drive path normalization and utilities.

use super::error::{StoreError, StoreResult};

/// Canonical path of the virtual root folder in a Drive Channel.
pub const ROOT_PATH: &str = "/";

/// Canonical path of the virtual Inbox folder for unmanaged Drive Channel files.
pub const INBOX_PATH: &str = "/Inbox";

/// Normalizes a virtual Drive path into canonical form:
/// - Always starts with `/`
/// - Uses `/` as the sole separator (converting `\` to `/`)
/// - Collapses repeated slashes
/// - Strips trailing `/` except for `"/"`
/// - Rejects `.` and `..` path traversal segments and NUL bytes
pub fn normalize_path(raw: &str) -> StoreResult<String> {
    if raw.contains('\0') {
        return Err(StoreError::InvalidPath("path contains NUL byte".to_owned()));
    }
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for segment in replaced.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." {
            return Err(StoreError::InvalidPath(format!(
                "path traversal segment not allowed: {raw}"
            )));
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Normalizes a non-root virtual Drive path (rejecting `"/"`).
pub fn normalize_non_root_path(raw: &str) -> StoreResult<String> {
    let norm = normalize_path(raw)?;
    if norm == ROOT_PATH {
        return Err(StoreError::InvalidPath(
            "root path '/' is not valid here".to_owned(),
        ));
    }
    Ok(norm)
}

/// Splits a normalized non-root Drive path into `(parent_path, name)`.
///
/// For `"/Docs/report.pdf"`, returns `("/Docs", "report.pdf")`.
/// For `"/report.pdf"`, returns `("/", "report.pdf")`.
pub fn split_parent_and_name(canonical: &str) -> StoreResult<(String, String)> {
    let norm = normalize_non_root_path(canonical)?;
    match norm.rfind('/') {
        Some(0) => Ok((ROOT_PATH.to_owned(), norm[1..].to_owned())),
        Some(idx) => Ok((norm[..idx].to_owned(), norm[idx + 1..].to_owned())),
        None => Err(StoreError::InvalidPath(norm)),
    }
}

/// Joins a canonical parent directory and a child entry name.
pub fn join_path(parent: &str, name: &str) -> StoreResult<String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(StoreError::InvalidPath(format!(
            "invalid entry name: {name}"
        )));
    }
    let norm_parent = normalize_path(parent)?;
    if norm_parent == ROOT_PATH {
        normalize_non_root_path(&format!("/{name}"))
    } else {
        normalize_non_root_path(&format!("{norm_parent}/{name}"))
    }
}

/// Returns all ancestor folder paths for a canonical path, ordered from shallowest to deepest,
/// excluding `"/"` itself.
///
/// For `"/a/b/c.txt"`, returns `["/a", "/a/b"]`.
pub fn ancestor_folders(canonical: &str) -> StoreResult<Vec<String>> {
    let norm = normalize_path(canonical)?;
    if norm == ROOT_PATH {
        return Ok(Vec::new());
    }
    let segments: Vec<&str> = norm[1..].split('/').collect();
    let mut ancestors = Vec::with_capacity(segments.len().saturating_sub(1));
    let mut current = String::new();
    for seg in segments.iter().take(segments.len().saturating_sub(1)) {
        current.push('/');
        current.push_str(seg);
        ancestors.push(current.clone());
    }
    Ok(ancestors)
}

/// Extracts the lowercased file extension without a leading dot, or `""` if none.
///
/// Leading-dot names like `".gitignore"` have no extension.
pub fn extension_of(name: &str) -> String {
    let trimmed = name.trim();
    match trimmed.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < trimmed.len() => trimmed[idx + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// Splits a filename into `(stem, dot_ext)` where `dot_ext` includes the leading `.` if present.
///
/// For `"report.pdf"`, returns `("report", ".pdf")`.
/// For `"README"`, returns `("README", "")`.
/// For `".env"`, returns `(".env", "")`.
pub fn split_stem_and_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < name.len() => (&name[..idx], &name[idx..]),
        _ => (name, ""),
    }
}

/// Sanitizes an arbitrary external filename (such as a Telegram document filename) into a safe
/// single path segment for `/Inbox`.
pub fn sanitize_file_name(raw: &str, fallback_message_id: i64) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = leaf
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != '\0')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        format!("file_{fallback_message_id}")
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths_and_rejects_traversal() {
        assert_eq!(normalize_path("/").unwrap(), "/");
        assert_eq!(normalize_path("").unwrap(), "/");
        assert_eq!(
            normalize_path("Docs\\Sub//file.txt/").unwrap(),
            "/Docs/Sub/file.txt"
        );
        assert!(normalize_path("/Docs/../secret").is_err());
        assert!(normalize_path("/Docs/./file").is_err());
        assert!(normalize_path("/bad\0path").is_err());
        assert!(normalize_non_root_path("/").is_err());
    }

    #[test]
    fn splits_parents_ancestors_and_extensions() {
        assert_eq!(
            split_parent_and_name("/Docs/report.PDF").unwrap(),
            ("/Docs".to_owned(), "report.PDF".to_owned())
        );
        assert_eq!(
            split_parent_and_name("/root.txt").unwrap(),
            ("/".to_owned(), "root.txt".to_owned())
        );
        assert_eq!(
            ancestor_folders("/a/b/c/file.txt").unwrap(),
            vec!["/a".to_owned(), "/a/b".to_owned(), "/a/b/c".to_owned()]
        );
        assert_eq!(extension_of("report.PDF"), "pdf");
        assert_eq!(extension_of(".gitignore"), "");
        assert_eq!(extension_of("README"), "");
        assert_eq!(split_stem_and_ext("archive.tar.gz"), ("archive.tar", ".gz"));
    }
}
