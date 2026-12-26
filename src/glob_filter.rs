//! Pure-Rust glob include/exclude filter backed by [`oms_platform_fs_safe::glob_match`].

use oms_platform_fs_safe::glob_match;
use oms_sdk::SdkError;

/// Maximum UTF-8 byte length accepted for a single glob pattern (`CS-37`).
pub const MAX_GLOB_PATTERN_BYTES: usize = 4_096;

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
    pub(crate) fn broker_glob_pattern(&self) -> String {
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
        if !normalized.contains('/') && normalized != "**" {
            format!("**/{normalized}")
        } else {
            normalized.to_owned()
        }
    }

    /// Returns `true` when `rel_path` matches includes (or includes are empty) and matches no
    /// exclusion pattern.
    pub fn matches(&self, rel_path: &str) -> bool {
        let included = if self.includes.is_empty() {
            true
        } else {
            self.includes
                .iter()
                .any(|pattern| matches_include(pattern, rel_path))
        };
        if !included {
            return false;
        }
        !self
            .excludes
            .iter()
            .any(|pattern| matches_exclude(pattern, rel_path))
    }

    /// Convert exclusions into [`oms_platform_fs_safe::WalkConfig::exclude_patterns`] format.
    pub(crate) fn walk_exclude_patterns(&self) -> Vec<String> {
        self.excludes
            .iter()
            .map(|pattern| {
                let mut trimmed = pattern.as_str();
                while let Some(rest) = trimmed.strip_prefix("./") {
                    trimmed = rest;
                }
                trimmed.to_owned()
            })
            .filter(|pattern| !pattern.is_empty())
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

    let mut chars = pattern.chars().peekable();
    let mut brace_depth: usize = 0;
    let mut in_class = false;
    let mut class_first = false;

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if chars.next().is_none() {
                return Err(SdkError::InvalidArgument(format!(
                    "malformed glob pattern `{pattern}`: trailing backslash"
                )));
            }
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
                if matches!(chars.peek(), Some('!' | '^')) {
                    let _next = chars.next();
                }
            }
            '{' => {
                brace_depth = brace_depth.saturating_add(1);
                if brace_depth > 16 {
                    return Err(SdkError::InvalidArgument(format!(
                        "malformed glob pattern `{pattern}`: brace nesting exceeds limit"
                    )));
                }
            }
            '}' => {
                let Some(next_depth) = brace_depth.checked_sub(1) else {
                    return Err(SdkError::InvalidArgument(format!(
                        "malformed glob pattern `{pattern}`: unmatched `}}`"
                    )));
                };
                brace_depth = next_depth;
            }
            _ => {}
        }
    }

    if in_class {
        return Err(SdkError::InvalidArgument(format!(
            "malformed glob pattern `{pattern}`: unclosed `[`"
        )));
    }
    if brace_depth != 0 {
        return Err(SdkError::InvalidArgument(format!(
            "malformed glob pattern `{pattern}`: unclosed `{{`"
        )));
    }
    Ok(())
}

fn matches_include(pattern: &str, rel_path: &str) -> bool {
    let normalized = normalize_glob(pattern);
    if normalized.is_empty() {
        return false;
    }
    if !normalized.contains('/') {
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
    if !normalized.contains('/') {
        return rel_path.split('/').any(|seg| glob_match(normalized, seg));
    }
    if glob_match(normalized, rel_path) {
        return true;
    }
    rel_path
        .strip_prefix(normalized)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` if any path segment is a hidden dot-entry (excluding `"."`).
pub(crate) fn has_hidden_component(rel_path: &str) -> bool {
    rel_path
        .split('/')
        .any(|seg| seg.starts_with('.') && seg.len() > 1)
}
