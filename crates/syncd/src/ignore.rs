//! Ignore-rule matching (built-in temporary/lock/OS files, `.arkeignore`, and Settings exclusion
//! patterns) and remote ARC Drive folder mapping (`Computers/<PC-Name>/<Folder>`).

use std::fs;
use std::path::Path;

use arke_remote::tg_store::normalize_non_root_path;

/// Name of the optional per-folder ignore file placed inside a synced local folder.
pub const ARKEIGNORE_FILENAME: &str = ".arkeignore";

/// Error returned when validating a local-to-remote sync folder mapping.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FolderMappingError {
    /// Local path is empty or not absolute.
    #[error("local sync folder path must be an absolute path")]
    InvalidLocalPath,
    /// Remote ARC Drive path is invalid, root-only, or targets a protected system/Trash folder.
    #[error("invalid ARC Drive remote path '{path}': {reason}")]
    InvalidRemotePath {
        /// The rejected remote path.
        path: String,
        /// Why the remote path was rejected.
        reason: String,
    },
}

/// Sanitizes a single path segment (PC name or folder leaf name) for canonical ARC Drive paths.
pub fn sanitize_drive_segment(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control()
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.').trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Computes the default ARC Drive remote path `/Computers/<PC-Name>/<Folder>` for `local_folder`.
pub fn default_remote_folder_path(local_folder: &Path, pc_name: &str) -> String {
    let safe_pc = sanitize_drive_segment(pc_name, "PC");
    let raw_leaf = local_folder
        .file_name()
        .and_then(|n| n.to_str())
        .or_else(|| {
            local_folder
                .to_str()
                .map(|s| s.trim_end_matches(['\\', '/', ':']))
        })
        .unwrap_or("Folder");
    let safe_folder = sanitize_drive_segment(raw_leaf, "Folder");
    format!("/Computers/{safe_pc}/{safe_folder}")
}

/// Resolves and validates a user-configured remote path (falling back to
/// [`default_remote_folder_path`] when `custom_remote` is `None` or blank).
pub fn resolve_remote_folder_path(
    local_folder: &Path,
    custom_remote: Option<&str>,
    pc_name: &str,
) -> Result<String, FolderMappingError> {
    if local_folder.as_os_str().is_empty() || !local_folder.is_absolute() {
        return Err(FolderMappingError::InvalidLocalPath);
    }

    let raw = match custom_remote.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => custom.to_owned(),
        None => default_remote_folder_path(local_folder, pc_name),
    };

    let normalized = raw.replace('\\', "/");
    let canonical = normalize_non_root_path(&normalized).map_err(|err| {
        FolderMappingError::InvalidRemotePath {
            path: raw,
            reason: err.to_string(),
        }
    })?;

    let lower = canonical.to_ascii_lowercase();
    if lower == "/.trash"
        || lower.starts_with("/.trash/")
        || lower == "/inbox"
        || lower.starts_with("/inbox/")
    {
        return Err(FolderMappingError::InvalidRemotePath {
            path: canonical,
            reason: "cannot sync into protected ARC Drive system or Trash folder".to_owned(),
        });
    }

    Ok(canonical)
}

/// Normalizes a local filesystem path into a canonical comparison key for overlap detection.
pub fn normalize_local_path_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = if let Some(unc) = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{unc}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        trimmed.to_owned()
    };
    let mut s = stripped.replace('\\', "/");
    while s.len() > 1 && s.ends_with('/') {
        if s.len() == 3 && s.as_bytes()[1] == b':' {
            break;
        }
        s.pop();
    }
    if cfg!(windows) {
        s = s.to_lowercase();
    }
    s
}

/// Returns `true` when two normalized local folder paths are equal or nested inside one another.
pub fn local_paths_overlap(a: &str, b: &str) -> bool {
    let a = normalize_local_path_key(a);
    let b = normalize_local_path_key(b);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let a_prefix = if a.ends_with('/') {
        a.clone()
    } else {
        format!("{a}/")
    };
    let b_prefix = if b.ends_with('/') {
        b.clone()
    } else {
        format!("{b}/")
    };
    b.starts_with(&a_prefix) || a.starts_with(&b_prefix)
}

/// Returns `true` when two canonical ARC Drive remote paths are equal or nested inside one another.
pub fn remote_paths_overlap(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/').to_ascii_lowercase();
    let b = b.trim_end_matches('/').to_ascii_lowercase();
    a == b || b.starts_with(&format!("{a}/")) || a.starts_with(&format!("{b}/"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RulePolarity {
    Ignore,
    Unignore,
}

#[derive(Clone, Debug)]
struct IgnoreRule {
    pattern: String,
    polarity: RulePolarity,
    dir_only: bool,
    anchored: bool,
    has_slash: bool,
}

impl IgnoreRule {
    fn parse(raw_line: &str) -> Option<Self> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        let (polarity, rest) = match trimmed.strip_prefix('!') {
            Some(r) => (RulePolarity::Unignore, r.trim()),
            None => (RulePolarity::Ignore, trimmed),
        };
        if rest.is_empty() {
            return None;
        }
        let normalized = rest.replace('\\', "/");
        let dir_only = normalized.ends_with('/');
        let without_trailing = normalized.trim_end_matches('/');
        let anchored = without_trailing.starts_with('/');
        let pattern = without_trailing
            .trim_start_matches('/')
            .to_ascii_lowercase();
        if pattern.is_empty() {
            return None;
        }
        let has_slash = pattern.contains('/');
        Some(Self {
            pattern,
            polarity,
            dir_only,
            anchored,
            has_slash,
        })
    }

    fn matches(&self, rel_lower: &str, is_dir: bool) -> bool {
        let segments: Vec<&str> = rel_lower.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            return false;
        }

        if self.dir_only {
            // A directory rule (e.g. `node_modules/` or `/dist/`) matches the directory itself
            // AND any descendant inside that directory.
            let max_dir_idx = if is_dir {
                segments.len()
            } else {
                segments.len().saturating_sub(1)
            };
            if max_dir_idx == 0 {
                return false;
            }
            if self.anchored || self.has_slash {
                for end in 1..=max_dir_idx {
                    let candidate = segments[..end].join("/");
                    if self.matches_path_str(&candidate) {
                        return true;
                    }
                }
                return false;
            }
            return segments[..max_dir_idx]
                .iter()
                .any(|seg| glob_match_segment(&self.pattern, seg));
        }

        if self.anchored {
            return glob_match_path(&self.pattern, rel_lower);
        }

        if self.has_slash {
            if glob_match_path(&self.pattern, rel_lower) {
                return true;
            }
            // Allow matching from any nested directory boundary when unanchored.
            for start in 1..segments.len() {
                let suffix = segments[start..].join("/");
                if glob_match_path(&self.pattern, &suffix) {
                    return true;
                }
            }
            return false;
        }

        // Single-segment pattern matches any path component (file or ancestor directory).
        segments
            .iter()
            .any(|seg| glob_match_segment(&self.pattern, seg))
    }

    fn matches_path_str(&self, candidate: &str) -> bool {
        if self.anchored {
            return glob_match_path(&self.pattern, candidate);
        }
        if glob_match_path(&self.pattern, candidate) {
            return true;
        }
        let segments: Vec<&str> = candidate.split('/').collect();
        for start in 1..segments.len() {
            let suffix = segments[start..].join("/");
            if glob_match_path(&self.pattern, &suffix) {
                return true;
            }
        }
        false
    }
}

/// Matches relative paths inside a synced local folder against built-in temporary/lock/OS rules,
/// `.arkeignore` rules, and user Settings exclusion patterns.
#[derive(Clone, Debug, Default)]
pub struct IgnoreMatcher {
    rules: Vec<IgnoreRule>,
}

impl IgnoreMatcher {
    /// Builds a matcher combining built-in rules, `.arkeignore` content (if any), and Settings
    /// exclusion patterns.
    pub fn new(arkeignore_text: Option<&str>, settings_patterns: &[String]) -> Self {
        let mut rules = Vec::new();
        for pattern in settings_patterns {
            if let Some(rule) = IgnoreRule::parse(pattern) {
                rules.push(rule);
            }
        }
        if let Some(text) = arkeignore_text {
            for line in text.lines() {
                if let Some(rule) = IgnoreRule::parse(line) {
                    rules.push(rule);
                }
            }
        }
        Self { rules }
    }

    /// Loads `.arkeignore` from `local_root` (if present) and merges it with `settings_patterns`.
    pub fn for_folder(local_root: &Path, settings_patterns: &[String]) -> Self {
        let arkeignore = fs::read_to_string(local_root.join(ARKEIGNORE_FILENAME)).ok();
        Self::new(arkeignore.as_deref(), settings_patterns)
    }

    /// Returns `true` when `rel_path` (using `/` or `\` separators relative to the synced root)
    /// should be ignored by two-way sync.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let normalized = rel_path
            .replace('\\', "/")
            .trim_matches('/')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }

        // Built-in temporary, Office lock, partial download, and OS metadata files are ALWAYS
        // ignored and cannot be overridden by negation rules.
        if is_built_in_ignored(&normalized) {
            return true;
        }

        let mut ignored = false;
        for rule in &self.rules {
            if rule.matches(&normalized, is_dir) {
                ignored = rule.polarity == RulePolarity::Ignore;
            }
        }
        ignored
    }
}

fn is_built_in_ignored(rel_lower: &str) -> bool {
    for segment in rel_lower.split('/').filter(|s| !s.is_empty()) {
        let ext = Path::new(segment)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if segment.starts_with("~$")
            || segment.starts_with(".arke-sync-")
            || ext.eq_ignore_ascii_case("tmp")
            || ext.eq_ignore_ascii_case("part")
            || ext.eq_ignore_ascii_case("crdownload")
            || segment == "thumbs.db"
            || segment == "desktop.ini"
        {
            return true;
        }
    }
    false
}

/// Glob matcher for a single path segment (`*` matches 0+ chars, `?` matches 1 char).
fn glob_match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pattern_idx: Option<usize> = None;
    let mut star_text_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pattern_idx = Some(pi);
            star_text_idx = ti;
            pi += 1;
        } else if let Some(sp) = star_pattern_idx {
            pi = sp + 1;
            star_text_idx += 1;
            ti = star_text_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Glob matcher across slash-separated path segments supporting `**` (zero or more segments),
/// `*`, and `?`.
fn glob_match_path(pattern: &str, path: &str) -> bool {
    let rule_parts: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let target_parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    glob_match_segments(&rule_parts, &target_parts)
}

fn glob_match_segments(pat: &[&str], path: &[&str]) -> bool {
    let mut dp = vec![vec![false; path.len() + 1]; pat.len() + 1];
    dp[0][0] = true;
    for i in 1..=pat.len() {
        if pat[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=pat.len() {
        for j in 1..=path.len() {
            if pat[i - 1] == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if dp[i - 1][j - 1] && glob_match_segment(pat[i - 1], path[j - 1]) {
                dp[i][j] = true;
            }
        }
    }
    dp[pat.len()][path.len()]
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;

    #[test]
    fn built_in_rules_ignore_temp_lock_and_os_files_at_any_depth() {
        let matcher = IgnoreMatcher::new(None, &[]);

        for ignored in [
            "~$Report.docx",
            "docs/~$budget.xlsx",
            "draft.tmp",
            "nested/cache.TMP",
            "download.part",
            "video.crdownload",
            "Thumbs.db",
            "photos/thumbs.db",
            "desktop.ini",
            "sub/Desktop.INI",
            ".arke-sync-123.tmp",
        ] {
            assert!(
                matcher.is_ignored(ignored, false),
                "expected built-in rule to ignore '{ignored}'"
            );
        }

        for kept in [
            "Report.docx",
            "docs/budget.xlsx",
            "notes.txt",
            "template.toml",
            "partner.pdf",
            ".arkeignore",
        ] {
            assert!(
                !matcher.is_ignored(kept, false),
                "expected normal file '{kept}' not to be ignored"
            );
        }
    }

    #[test]
    fn arkeignore_and_settings_patterns_support_globs_dirs_anchoring_and_negation() {
        let arkeignore = "\
# Build output and logs
node_modules/
*.log
!important.log
/root-only.txt
build/**/*.o
";
        let settings = vec!["dist/".to_owned(), "*.bak".to_owned(), "secret?".to_owned()];
        let matcher = IgnoreMatcher::new(Some(arkeignore), &settings);

        assert!(matcher.is_ignored("node_modules", true));
        assert!(matcher.is_ignored("node_modules/pkg/index.js", false));
        assert!(matcher.is_ignored("apps/web/node_modules/a.js", false));
        assert!(matcher.is_ignored("debug.log", false));
        assert!(matcher.is_ignored("sub/trace.log", false));
        assert!(!matcher.is_ignored("important.log", false));
        assert!(matcher.is_ignored("root-only.txt", false));
        assert!(!matcher.is_ignored("nested/root-only.txt", false));
        assert!(matcher.is_ignored("build/x86/main.o", false));
        assert!(matcher.is_ignored("build/main.o", false));
        assert!(matcher.is_ignored("dist", true));
        assert!(matcher.is_ignored("dist/bundle.js", false));
        assert!(matcher.is_ignored("old.bak", false));
        assert!(matcher.is_ignored("secret1", false));
        assert!(!matcher.is_ignored("secret12", false));
        // Built-in temp/lock rules cannot be bypassed even with `!*.tmp`.
        let bypass_attempt = IgnoreMatcher::new(Some("!*.tmp\n!~$*"), &[]);
        assert!(bypass_attempt.is_ignored("lock.tmp", false));
        assert!(bypass_attempt.is_ignored("~$doc.docx", false));
    }

    #[test]
    fn loads_arkeignore_from_disk_folder() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(ARKEIGNORE_FILENAME), "target/\n*.cache\n").unwrap();

        let matcher = IgnoreMatcher::for_folder(dir.path(), &["*.swp".to_owned()]);
        assert!(matcher.is_ignored("target/debug/app.exe", false));
        assert!(matcher.is_ignored("data.cache", false));
        assert!(matcher.is_ignored("edit.swp", false));
        assert!(!matcher.is_ignored("src/main.rs", false));
    }

    #[test]
    fn maps_default_computers_path_and_validates_custom_remote_paths() {
        let local = Path::new(r"D:\Projects");
        assert_eq!(
            default_remote_folder_path(local, "WORKSTATION-01"),
            "/Computers/WORKSTATION-01/Projects"
        );
        assert_eq!(
            resolve_remote_folder_path(local, None, "WORKSTATION-01").unwrap(),
            "/Computers/WORKSTATION-01/Projects"
        );
        assert_eq!(
            resolve_remote_folder_path(local, Some("   "), "My:PC/01").unwrap(),
            "/Computers/My_PC_01/Projects"
        );
        assert_eq!(
            resolve_remote_folder_path(local, Some("Work/Projects/"), "PC").unwrap(),
            "/Work/Projects"
        );
        assert_eq!(
            resolve_remote_folder_path(local, Some("/Team/Docs"), "PC").unwrap(),
            "/Team/Docs"
        );

        // Protected or invalid remote paths are rejected.
        assert!(resolve_remote_folder_path(local, Some("/"), "PC").is_err());
        assert!(resolve_remote_folder_path(local, Some("/.trash"), "PC").is_err());
        assert!(resolve_remote_folder_path(local, Some("/.trash/sub"), "PC").is_err());
        assert!(resolve_remote_folder_path(local, Some("/Inbox"), "PC").is_err());
        assert!(resolve_remote_folder_path(local, Some("/Inbox/sub"), "PC").is_err());
        assert!(resolve_remote_folder_path(local, Some("/a/../b"), "PC").is_err());
    }
}
