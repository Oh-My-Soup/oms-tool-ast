//! Pure-Rust glob include/exclude filter backed by [`oms_platform_fs_safe::glob_match`].

use oms_platform_fs_safe::glob_match;
use oms_sdk::SdkError;

/// Maximum UTF-8 byte length accepted by the tool's NFA-backed glob filter (`CS-37`).
///
/// The platform accepts 4,096-byte exact rules through a private fast path, but the public matcher
/// used here needs one fewer byte to validate the negated probe deterministically.
pub const MAX_GLOB_PATTERN_BYTES: usize = 4_095;

/// Maximum number of glob / exclusion patterns accepted in one invocation (`CS-37`).
pub const MAX_GLOB_PATTERNS_COUNT: usize = 64;

/// Parsed positive include globs and negative `!glob` exclusions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobFilterSet {
    /// Positive include globs (empty means include every candidate path).
    pub includes: Vec<String>,
    /// Positive forms of exclusion patterns (any matching path is excluded).
    pub excludes: Vec<String>,
}

impl GlobFilterSet {
    /// Parse inline `;`-delimited globs (with optional leading `!` exclusions) and explicit
    /// exclusion lists, validating syntax and byte bounds fail-closed (`CS-34`, `CS-37`).
    pub fn parse(
        inline_glob: Option<&str>,
        extra_excludes: Option<&[String]>,
    ) -> Result<Self, SdkError> {
        let mut includes = Vec::new();
        let mut excludes = Vec::new();

        if let Some(spec) = inline_glob {
            for token in split_glob_tokens(spec) {
                classify_token(token, &mut includes, &mut excludes)?;
            }
        }
        if let Some(list) = extra_excludes {
            for raw in list {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let positive = trimmed.strip_prefix('!').unwrap_or(trimmed);
                validate_glob(positive)?;
                excludes.push(positive.to_owned());
            }
        }

        let total = includes.len().saturating_add(excludes.len());
        if total > MAX_GLOB_PATTERNS_COUNT {
            return Err(SdkError::InvalidArgument(format!(
                "too many glob patterns ({total} exceeds maximum of {MAX_GLOB_PATTERNS_COUNT})"
            )));
        }

        Ok(Self { includes, excludes })
    }

    /// Build a single normalized pattern for [`oms_sdk::HostFsGlobRequest::pattern`].
    pub(crate) fn broker_glob_pattern(&self, scope_is_root: bool) -> String {
        if self.includes.len() != 1 {
            return "**/*".to_owned();
        }
        let Some(raw) = self.includes.first() else {
            return "**/*".to_owned();
        };
        let normalized = normalize_glob(raw);
        if normalized.is_empty() {
            return "**/*".to_owned();
        }
        if is_anchored(raw) {
            // The broker evaluates its pattern relative to `relative_path`. Fetch broadly in a
            // non-root scope and let `matches_scoped` enforce the workspace-root anchor.
            return if scope_is_root {
                normalized.to_owned()
            } else {
                "**/*".to_owned()
            };
        }
        if !normalized.contains('/') && normalized != "**" {
            let recursive = format!("**/{normalized}");
            if compiles(&recursive) {
                return recursive;
            }
            // The prefix can push a valid basename over the broker's compile limits.
            "**/*".to_owned()
        } else {
            normalized.to_owned()
        }
    }

    /// Returns `true` when `rel_path` matches includes (or includes are empty) and matches no
    /// exclusion pattern.
    pub fn matches(&self, rel_path: &str) -> bool {
        self.matches_scoped(rel_path, rel_path)
    }

    /// Match patterns for a discovery scope while preserving workspace-root anchoring.
    ///
    /// Unanchored patterns keep their established scope-relative meaning. A leading `/` always
    /// selects the workspace-root-relative path, regardless of the requested discovery scope.
    pub(crate) fn matches_scoped(&self, root_rel_path: &str, scope_rel_path: &str) -> bool {
        let included = if self.includes.is_empty() {
            true
        } else {
            self.includes.iter().any(|pattern| {
                let rel_path = if is_anchored(pattern) {
                    root_rel_path
                } else {
                    scope_rel_path
                };
                matches_include(pattern, rel_path)
            })
        };
        if !included {
            return false;
        }
        !self.excludes.iter().any(|pattern| {
            let rel_path = if is_anchored(pattern) {
                root_rel_path
            } else {
                scope_rel_path
            };
            matches_exclude(pattern, rel_path)
        })
    }

    /// Convert exclusions into [`oms_platform_fs_safe::WalkConfig::exclude_patterns`] format.
    pub(crate) fn walk_exclude_patterns(&self) -> Vec<String> {
        self.excludes
            .iter()
            .filter_map(|pattern| {
                let normalized = normalize_glob(pattern);
                if normalized.is_empty() {
                    return None;
                }
                let capacity = normalized
                    .len()
                    .saturating_add(usize::from(is_anchored(pattern)))
                    .saturating_add(usize::from(pattern.ends_with('/')));
                let mut rule = String::with_capacity(capacity);
                if is_anchored(pattern) {
                    rule.push('/');
                }
                rule.push_str(normalized);
                if pattern.ends_with('/') {
                    rule.push('/');
                }
                Some(rule)
            })
            .collect()
    }
}

fn classify_token(
    token: &str,
    includes: &mut Vec<String>,
    excludes: &mut Vec<String>,
) -> Result<(), SdkError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if let Some(rest) = trimmed.strip_prefix('!') {
        if rest.is_empty() {
            return Err(SdkError::InvalidArgument(
                "exclusion glob `!` must not be empty".to_owned(),
            ));
        }
        validate_glob(rest)?;
        excludes.push(rest.to_owned());
    } else {
        validate_glob(trimmed)?;
        includes.push(trimmed.to_owned());
    }
    Ok(())
}

fn split_glob_tokens(input: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut brace_depth: usize = 0;
    let mut in_class = false;
    let mut class_first = false;
    let mut start: usize = 0;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if in_class {
            if ch == ']' && !class_first {
                in_class = false;
            }
            class_first = false;
            continue;
        }
        match ch {
            '[' => {
                in_class = true;
                class_first = true;
            }
            '{' => brace_depth = brace_depth.saturating_add(1),
            '}' => brace_depth = brace_depth.saturating_sub(1),
            ';' if brace_depth == 0 => {
                if let Some(seg) = input.get(start..idx) {
                    tokens.push(seg);
                }
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    if let Some(tail) = input.get(start..) {
        tokens.push(tail);
    }
    tokens
}

fn normalize_glob(pattern: &str) -> &str {
    let mut trimmed = pattern;
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed.trim_end_matches('/').trim_start_matches('/')
}

fn validate_glob(pattern: &str) -> Result<(), SdkError> {
    if pattern.is_empty() {
        return Err(SdkError::InvalidArgument(
            "glob pattern must not be empty".to_owned(),
        ));
    }
    if pattern.len() > MAX_GLOB_PATTERN_BYTES {
        return Err(SdkError::InvalidArgument(format!(
            "glob pattern length {} exceeds maximum of {MAX_GLOB_PATTERN_BYTES} bytes",
            pattern.len()
        )));
    }
    if pattern.bytes().any(|byte| byte == 0) {
        return Err(SdkError::InvalidArgument(
            "glob pattern must not contain NUL bytes".to_owned(),
        ));
    }
    let normalized = normalize_glob(pattern);
    if normalized.is_empty() {
        return Err(SdkError::InvalidArgument(format!(
            "malformed glob pattern `{pattern}`: pattern must not be empty after normalizing slashes"
        )));
    }
    if pattern.starts_with('!') || normalized.starts_with('!') {
        return Err(SdkError::InvalidArgument(format!(
            "malformed glob pattern `{pattern}`: unexpected leading `!`"
        )));
    }

    if !compiles(normalized) {
        return Err(SdkError::InvalidArgument(format!(
            "malformed glob pattern `{pattern}` or glob complexity limit exceeded"
        )));
    }
    Ok(())
}

// The platform exposes only a boolean matcher. On an empty probe a valid pattern
// or its negation must match; compilation failures return false for both. Fail
// closed if even the negated probe cannot fit the platform's byte budget.
fn compiles(pattern: &str) -> bool {
    glob_match(pattern, "") || glob_match(&format!("!{pattern}"), "")
}

fn is_anchored(pattern: &str) -> bool {
    pattern.trim_start_matches("./").starts_with('/')
}

fn matches_include(pattern: &str, rel_path: &str) -> bool {
    let normalized = normalize_glob(pattern);
    if normalized.is_empty() {
        return false;
    }
    if !is_anchored(pattern) && !normalized.contains('/') {
        let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
        return glob_match(normalized, basename) || glob_match(normalized, rel_path);
    }
    glob_match(normalized, rel_path)
}

fn matches_exclude(pattern: &str, rel_path: &str) -> bool {
    let normalized = normalize_glob(pattern);
    if normalized.is_empty() {
        return false;
    }
    let anchored = is_anchored(pattern);
    let basename_only = !anchored && !normalized.contains('/');
    let mut candidate = rel_path;
    let mut directory = false;
    loop {
        let (parent, name) = candidate.rsplit_once('/').unzip();
        let target = if basename_only {
            name.unwrap_or(candidate)
        } else {
            candidate
        };
        if (directory || !pattern.ends_with('/')) && glob_match(normalized, target) {
            return true;
        }

        let Some(ancestor) = parent else {
            return false;
        };
        candidate = ancestor;
        directory = true;
    }
}

/// Returns `true` if any path segment is a hidden dot-entry (excluding `"."`).
pub(crate) fn has_hidden_component(rel_path: &str) -> bool {
    rel_path
        .split('/')
        .any(|seg| seg.starts_with('.') && seg.len() > 1)
}

#[cfg(test)]
mod tests {
    use super::{GlobFilterSet, MAX_GLOB_PATTERN_BYTES};

    #[test]
    fn anchored_patterns_use_the_workspace_root_inside_a_scope() {
        let excluded = GlobFilterSet::parse(None, Some(&["/src/generated/".to_owned()])).unwrap();
        assert!(!excluded.matches_scoped("src/generated/api.rs", "generated/api.rs"));
        assert!(excluded.matches_scoped("src/root/generated/api.rs", "root/generated/api.rs"));

        let included = GlobFilterSet::parse(Some("/src/*.rs"), None).unwrap();
        assert!(included.matches_scoped("src/lib.rs", "lib.rs"));
        assert!(!included.matches_scoped("other/lib.rs", "lib.rs"));
        let root_only = GlobFilterSet::parse(Some("/lib.rs"), None).unwrap();
        assert!(!root_only.matches_scoped("src/lib.rs", "lib.rs"));

        let scoped = GlobFilterSet::parse(Some("lib/*.rs"), None).unwrap();
        assert!(scoped.matches_scoped("src/lib/a.rs", "lib/a.rs"));

        assert_eq!(included.broker_glob_pattern(false), "**/*");
        assert_eq!(included.broker_glob_pattern(true), "src/*.rs");
        let repeated = GlobFilterSet::parse(None, Some(&["//generated//".to_owned()])).unwrap();
        assert_eq!(repeated.walk_exclude_patterns(), ["/generated/"]);
    }

    #[test]
    fn literal_pattern_limit_matches_the_public_nfa_filter() {
        let accepted = "a".repeat(MAX_GLOB_PATTERN_BYTES);
        assert!(GlobFilterSet::parse(Some(&accepted), None).is_ok());
        let rejected = "a".repeat(MAX_GLOB_PATTERN_BYTES + 1);
        assert!(GlobFilterSet::parse(Some(&rejected), None).is_err());
    }
}
