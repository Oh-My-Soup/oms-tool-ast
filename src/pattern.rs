//! Typed metavariable identifiers, compiled structural patterns, and replacement template
//! validation and rendering.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};

use crate::{
    error::AstError,
    language::Language,
    lexer::{Token, TokenKind},
    tree::{TokenNode, parse_pattern_tree},
    workspace::MAX_AST_FILE_BYTES,
};

/// Maximum UTF-8 byte length accepted for a single AST pattern or replacement template (`CS-37`).
pub const MAX_PATTERN_BYTES: usize = 8 * 1024;

/// Maximum UTF-8 byte length permitted for a single rendered replacement (`CS-37`).
pub const MAX_REPLACEMENT_BYTES: usize = MAX_AST_FILE_BYTES;

/// Maximum UTF-8 byte length accepted for a single metavariable identifier (`CS-37`).
pub const MAX_METAVAR_NAME_LEN: usize = 64;

/// Validated uppercase metavariable identifier (e.g. `IDENT`, `ARGS`, `EXPR`) (`CS-27`/`CS-82`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MetaVarName(String);

impl MetaVarName {
    /// Validate and construct a [`MetaVarName`].
    ///
    /// Names must be non-empty, at most [`MAX_METAVAR_NAME_LEN`] bytes, start with an ASCII
    /// uppercase letter (`A..=Z`), and contain only ASCII uppercase letters, digits, or `_`.
    pub fn parse(raw: &str) -> Result<Self, AstError> {
        if raw.is_empty() || raw.len() > MAX_METAVAR_NAME_LEN {
            return Err(AstError::InvalidPattern {
                reason: format!(
                    "metavariable name length must be 1..={MAX_METAVAR_NAME_LEN} bytes"
                ),
            });
        }
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(AstError::InvalidPattern {
                reason: "metavariable name must not be empty".to_owned(),
            });
        };
        if !first.is_ascii_uppercase() {
            return Err(AstError::InvalidPattern {
                reason: format!(
                    "metavariable name `{raw}` must start with an ASCII uppercase letter"
                ),
            });
        }
        if !bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_') {
            return Err(AstError::InvalidPattern {
                reason: format!(
                    "metavariable name `{raw}` must contain only ASCII uppercase letters, digits, or `_`"
                ),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the raw metavariable identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MetaVarName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A compiled structural AST pattern for a specific [`Language`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPattern {
    /// Original pattern text.
    pub raw: String,
    /// Language the pattern was compiled for.
    pub language: Language,
    /// Structural pattern nodes (containing literals, groups, and metavariables).
    pub(crate) nodes: Vec<TokenNode>,
    /// Single-node metavariable names declared in this pattern (`$NAME`).
    pub single_vars: BTreeSet<MetaVarName>,
    /// Variadic metavariable names declared in this pattern (`$$$NAME`).
    pub multi_vars: BTreeSet<MetaVarName>,
}

impl CompiledPattern {
    /// Compile `raw_pattern` for `language`, validating non-emptiness, byte limits, balanced
    /// delimiters, metavariable syntax, and non-conflicting single/multi variable names.
    pub fn compile(raw_pattern: &str, language: Language) -> Result<Self, AstError> {
        let trimmed = raw_pattern.trim();
        if trimmed.is_empty() {
            return Err(AstError::InvalidPattern {
                reason: "pattern must not be empty".to_owned(),
            });
        }
        if trimmed.len() > MAX_PATTERN_BYTES {
            return Err(AstError::InvalidPattern {
                reason: format!(
                    "pattern length {} exceeds maximum of {MAX_PATTERN_BYTES} bytes",
                    trimmed.len()
                ),
            });
        }

        let nodes = parse_pattern_tree(trimmed, language)?;
        if nodes.is_empty() {
            return Err(AstError::InvalidPattern {
                reason: "pattern contains only whitespace or comments".to_owned(),
            });
        }

        let mut single_vars = BTreeSet::new();
        let mut multi_vars = BTreeSet::new();
        let mut has_concrete_anchor = false;
        validate_pattern_nodes(
            &nodes,
            &mut single_vars,
            &mut multi_vars,
            &mut has_concrete_anchor,
        )?;

        if !has_concrete_anchor {
            return Err(AstError::InvalidPattern {
                reason: "pattern must contain at least one concrete token or delimiter (bare wildcard patterns like `$X` or `$$$` are not allowed)".to_owned(),
            });
        }

        Ok(Self {
            raw: trimmed.to_owned(),
            language,
            nodes,
            single_vars,
            multi_vars,
        })
    }
}

fn validate_pattern_nodes(
    nodes: &[TokenNode],
    single_vars: &mut BTreeSet<MetaVarName>,
    multi_vars: &mut BTreeSet<MetaVarName>,
    has_concrete_anchor: &mut bool,
) -> Result<(), AstError> {
    let mut prev_atom: Option<&Token> = None;

    for node in nodes {
        match node {
            TokenNode::Atom(token) => {
                // Reject partial metavariables attached directly to an identifier (e.g. `prefix$VAR`).
                if is_meta_token(&token.kind) {
                    if let Some(prev) = prev_atom {
                        if prev.kind == TokenKind::Ident && prev.span.end == token.span.start {
                            return Err(AstError::InvalidPattern {
                                reason: format!(
                                    "partial metavariable `{}{}` is not allowed; metavariables must stand as whole tokens",
                                    prev.text, token.text
                                ),
                            });
                        }
                    }
                }
                match &token.kind {
                    TokenKind::MetaSingle(name) => {
                        if multi_vars.contains(name) {
                            return Err(AstError::InvalidPattern {
                                reason: format!(
                                    "metavariable `{name}` cannot be used as both `$` and `$$$` in the same pattern"
                                ),
                            });
                        }
                        single_vars.insert(name.clone());
                    }
                    TokenKind::MetaMulti(name) => {
                        if single_vars.contains(name) {
                            return Err(AstError::InvalidPattern {
                                reason: format!(
                                    "metavariable `{name}` cannot be used as both `$` and `$$$` in the same pattern"
                                ),
                            });
                        }
                        multi_vars.insert(name.clone());
                    }
                    TokenKind::MetaSingleWildcard | TokenKind::MetaMultiWildcard => {}
                    _ => {
                        *has_concrete_anchor = true;
                    }
                }
                prev_atom = Some(token);
            }
            TokenNode::Group { children, .. } => {
                *has_concrete_anchor = true;
                validate_pattern_nodes(children, single_vars, multi_vars, has_concrete_anchor)?;
                prev_atom = None;
            }
        }
    }

    Ok(())
}

const fn is_meta_token(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::MetaSingle(_)
            | TokenKind::MetaSingleWildcard
            | TokenKind::MetaMulti(_)
            | TokenKind::MetaMultiWildcard
    )
}

/// Piece of a parsed replacement template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplateSegment {
    Literal(String),
    SingleVar(MetaVarName),
    MultiVar(MetaVarName),
}

/// Validated replacement template ready for metavariable substitution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacementTemplate {
    raw: String,
    segments: Vec<TemplateSegment>,
}

impl ReplacementTemplate {
    /// Parse and validate `template` against the metavariables declared in `pattern`.
    ///
    /// Rejects oversized templates, invalid `$$NAME` prefixes, anonymous wildcard references
    /// (`$_` / `$$$`), and any metavariable name not bound by `pattern`.
    pub fn compile(template: &str, pattern: &CompiledPattern) -> Result<Self, AstError> {
        if template.len() > MAX_PATTERN_BYTES {
            return Err(AstError::InvalidTemplate {
                reason: format!(
                    "replacement template length {} exceeds maximum of {MAX_PATTERN_BYTES} bytes",
                    template.len()
                ),
            });
        }

        let bytes = template.as_bytes();
        let mut segments = Vec::new();
        let mut lit_start: usize = 0;
        let mut cursor: usize = 0;

        while cursor < bytes.len() {
            if bytes.get(cursor) != Some(&b'$') {
                cursor = cursor.saturating_add(1);
                continue;
            }
            let rest = bytes.get(cursor..).unwrap_or_default();

            if rest.starts_with(b"$$$") {
                let name_start = cursor.saturating_add(3);
                if let Some(&first) = bytes.get(name_start) {
                    if first.is_ascii_uppercase() {
                        let name_end = scan_upper_ident(bytes, name_start);
                        let raw_name = template.get(name_start..name_end).unwrap_or_default();
                        let name = MetaVarName::parse(raw_name).map_err(|err| {
                            AstError::InvalidTemplate {
                                reason: err.to_string(),
                            }
                        })?;
                        if !pattern.multi_vars.contains(&name) {
                            return Err(AstError::InvalidTemplate {
                                reason: format!(
                                    "replacement template references unbound variadic metavariable `$$${name}`"
                                ),
                            });
                        }
                        push_literal(&mut segments, template, lit_start, cursor);
                        segments.push(TemplateSegment::MultiVar(name));
                        cursor = name_end;
                        lit_start = cursor;
                        continue;
                    }
                    if first == b'_' {
                        return Err(AstError::InvalidTemplate {
                            reason: "replacement template cannot reference anonymous wildcard `$$$_`; name the capture (e.g. `$$$ARGS`)".to_owned(),
                        });
                    }
                }
                return Err(AstError::InvalidTemplate {
                    reason: "replacement template cannot reference unnamed `$$$`; name the capture (e.g. `$$$ARGS`)".to_owned(),
                });
            }

            if rest.starts_with(b"$$")
                && bytes
                    .get(cursor.saturating_add(2))
                    .is_some_and(|byte| byte.is_ascii_uppercase() || *byte == b'_')
            {
                return Err(AstError::InvalidTemplate {
                    reason: "invalid `$$` metavariable in replacement template; use `$NAME` or `$$$NAME`".to_owned(),
                });
            }

            let name_start = cursor.saturating_add(1);
            if let Some(&first) = bytes.get(name_start) {
                if first.is_ascii_uppercase() {
                    let name_end = scan_upper_ident(bytes, name_start);
                    let raw_name = template.get(name_start..name_end).unwrap_or_default();
                    let name =
                        MetaVarName::parse(raw_name).map_err(|err| AstError::InvalidTemplate {
                            reason: err.to_string(),
                        })?;
                    if !pattern.single_vars.contains(&name) {
                        return Err(AstError::InvalidTemplate {
                            reason: format!(
                                "replacement template references unbound metavariable `${name}`"
                            ),
                        });
                    }
                    push_literal(&mut segments, template, lit_start, cursor);
                    segments.push(TemplateSegment::SingleVar(name));
                    cursor = name_end;
                    lit_start = cursor;
                    continue;
                }
                if first == b'_' {
                    return Err(AstError::InvalidTemplate {
                        reason: "replacement template cannot reference anonymous wildcard `$_`; name the capture (e.g. `$VAR`)".to_owned(),
                    });
                }
            }

            // Literal `$` (e.g. JS `$el` or `${expr}`): continue scanning as literal text.
            cursor = cursor.saturating_add(1);
        }

        push_literal(&mut segments, template, lit_start, bytes.len());
        Ok(Self {
            raw: template.to_owned(),
            segments,
        })
    }

    /// Borrow the raw template string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// This template with `line_ending` after each line of its own text. Captured text keeps the
    /// line endings of the file that it comes from.
    pub(crate) fn with_line_ending(&self, line_ending: &str) -> Cow<'_, Self> {
        if !self.raw.contains('\n') {
            return Cow::Borrowed(self);
        }

        let convert = |text: &str| text.replace("\r\n", "\n").replace('\n', line_ending);
        let segments = self
            .segments
            .iter()
            .map(|segment| match segment {
                TemplateSegment::Literal(text) => TemplateSegment::Literal(convert(text)),
                variable => variable.clone(),
            })
            .collect();
        Cow::Owned(Self {
            raw: convert(&self.raw),
            segments,
        })
    }

    /// Render the replacement string using `captures`, enforcing [`MAX_REPLACEMENT_BYTES`] before
    /// allocating to prevent template memory amplification (`CS-37`).
    pub fn render(&self, captures: &BTreeMap<MetaVarName, String>) -> Result<String, AstError> {
        self.render_bounded(captures, MAX_REPLACEMENT_BYTES)
    }

    /// Render the replacement string using `captures`, failing closed with
    /// [`AstError::LimitExceeded`] before allocating if the rendered byte length would exceed
    /// `max_bytes` (`CS-36`, `CS-37`).
    pub fn render_bounded(
        &self,
        captures: &BTreeMap<MetaVarName, String>,
        max_bytes: usize,
    ) -> Result<String, AstError> {
        let mut total_bytes: usize = 0;
        for segment in &self.segments {
            let segment_len = match segment {
                TemplateSegment::Literal(lit) => lit.len(),
                TemplateSegment::SingleVar(name) => {
                    let value = captures
                        .get(name)
                        .ok_or_else(|| AstError::InvalidTemplate {
                            reason: format!("missing capture for `${name}` during substitution"),
                        })?;
                    value.len()
                }
                TemplateSegment::MultiVar(name) => captures.get(name).map_or(0, String::len),
            };
            total_bytes = total_bytes
                .checked_add(segment_len)
                .filter(|&len| len <= max_bytes)
                .ok_or_else(|| AstError::LimitExceeded {
                    reason: format!("rendered replacement exceeds maximum of {max_bytes} bytes"),
                })?;
        }

        let mut out = String::with_capacity(total_bytes);
        for segment in &self.segments {
            match segment {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::SingleVar(name) => {
                    let value = captures
                        .get(name)
                        .ok_or_else(|| AstError::InvalidTemplate {
                            reason: format!("missing capture for `${name}` during substitution"),
                        })?;
                    out.push_str(value);
                }
                TemplateSegment::MultiVar(name) => {
                    let value = captures.get(name).map_or("", String::as_str);
                    out.push_str(value);
                }
            }
        }
        Ok(out)
    }
}

fn push_literal(segments: &mut Vec<TemplateSegment>, source: &str, start: usize, end: usize) {
    if end > start {
        if let Some(slice) = source.get(start..end) {
            segments.push(TemplateSegment::Literal(slice.to_owned()));
        }
    }
}

fn scan_upper_ident(bytes: &[u8], start: usize) -> usize {
    let mut cursor = start;
    while let Some(&byte) = bytes.get(cursor) {
        if byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_' {
            cursor = cursor.saturating_add(1);
        } else {
            break;
        }
    }
    cursor
}
