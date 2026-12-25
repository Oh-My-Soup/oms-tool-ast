//! Language-aware pure-Rust structural tokenizer.
//!
//! Comments and whitespace are skipped (never emitted into the token stream), string/raw/template
//! literals become single opaque atoms, and balanced delimiters (`()`, `[]`, `{}`) are tagged for
//! structural tree construction.

mod comments;
mod literals;

use crate::{
    error::AstError,
    language::Language,
    lexer::{
        comments::{skip_block_comment, skip_line_comment},
        literals::{
            advance_utf8_char, scan_go_raw_string, scan_js_template_string, scan_number,
            scan_operator, scan_quoted_string, scan_rust_char_or_lifetime,
            scan_triple_quoted_string, try_scan_cpp_raw_string, try_scan_js_regex_literal,
            try_scan_python_string, try_scan_rust_prefixed_literal,
        },
    },
    line_index::ByteSpan,
    pattern::MetaVarName,
};

/// Hard cap on tokens produced from a single source file (`CS-37`).
pub const MAX_TOKENS_PER_FILE: usize = 250_000;

/// Hard cap on tokens allowed in a single search/rewrite pattern (`CS-37`).
pub const MAX_TOKENS_PER_PATTERN: usize = 2_048;

/// Balanced delimiter pair recognized by the structural tree builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelimKind {
    /// Parentheses `(...)`.
    Paren,
    /// Square brackets `[...]`.
    Bracket,
    /// Curly braces `{...}`.
    Brace,
}

impl DelimKind {
    /// Opening delimiter character.
    pub const fn open_char(self) -> char {
        match self {
            Self::Paren => '(',
            Self::Bracket => '[',
            Self::Brace => '{',
        }
    }

    /// Closing delimiter character.
    pub const fn close_char(self) -> char {
        match self {
            Self::Paren => ')',
            Self::Bracket => ']',
            Self::Brace => '}',
        }
    }
}

/// Classification of a lexed token.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// Identifier or keyword.
    Ident,
    /// Numeric literal.
    Number,
    /// String, raw string, multiline string, template string, or JS regex literal.
    String,
    /// Character or rune literal.
    Char,
    /// Rust lifetime (`'a`, `'static`, `'_`).
    Lifetime,
    /// Operator or punctuation symbol.
    Punct,
    /// Opening delimiter `(`, `[`, or `{`.
    OpenDelim(DelimKind),
    /// Closing delimiter `)`, `]`, or `}`.
    CloseDelim(DelimKind),
    /// Pattern-only single-node capturing metavariable (`$NAME`).
    MetaSingle(MetaVarName),
    /// Pattern-only single-node non-capturing wildcard (`$_`).
    MetaSingleWildcard,
    /// Pattern-only variadic capturing metavariable (`$$$NAME`).
    MetaMulti(MetaVarName),
    /// Pattern-only variadic non-capturing wildcard (`$$$` or `$$$_`).
    MetaMultiWildcard,
}

/// A single lexed token with its exact byte span and verbatim source slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Token category.
    pub kind: TokenKind,
    /// Exact byte span within the input text.
    pub span: ByteSpan,
    /// Verbatim token text.
    pub text: String,
}

/// Output of lexing a source file or pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LexOutput {
    pub(crate) tokens: Vec<Token>,
    pub(crate) diagnostics: Vec<String>,
}

/// Lex source code for `language` (comments and whitespace omitted).
pub(crate) fn lex_source(source: &str, language: Language) -> Result<LexOutput, AstError> {
    lex_inner(source, language, false, MAX_TOKENS_PER_FILE)
}

/// Lex a structural pattern for `language` with metavariable recognition enabled.
pub(crate) fn lex_pattern(pattern: &str, language: Language) -> Result<LexOutput, AstError> {
    lex_inner(pattern, language, true, MAX_TOKENS_PER_PATTERN)
}

fn lex_inner(
    source: &str,
    language: Language,
    pattern_mode: bool,
    max_tokens: usize,
) -> Result<LexOutput, AstError> {
    let bytes = source.as_bytes();
    let mut cursor: usize = 0;
    let mut tokens: Vec<Token> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();

    while cursor < bytes.len() {
        let Some(&byte) = bytes.get(cursor) else {
            break;
        };

        // 1. Skip whitespace.
        if byte.is_ascii_whitespace() {
            cursor = cursor.saturating_add(1);
            continue;
        }
        if !byte.is_ascii() {
            if let Some(ch) = source.get(cursor..).and_then(|rest| rest.chars().next()) {
                if ch.is_whitespace() {
                    cursor = cursor.saturating_add(ch.len_utf8());
                    continue;
                }
            }
        }

        // 2. Skip comments (never emitted into token stream).
        if language.has_line_slash_comments()
            && byte == b'/'
            && bytes.get(cursor.saturating_add(1)) == Some(&b'/')
        {
            cursor = skip_line_comment(bytes, cursor);
            continue;
        }
        if language.has_block_slash_comments()
            && byte == b'/'
            && bytes.get(cursor.saturating_add(1)) == Some(&b'*')
        {
            let (end, diag) =
                skip_block_comment(bytes, cursor, language.has_nested_block_comments());
            if let Some(msg) = diag {
                diagnostics.push(msg);
            }
            cursor = end;
            continue;
        }
        if language.has_hash_comments() && byte == b'#' {
            cursor = skip_line_comment(bytes, cursor);
            continue;
        }

        if tokens.len() >= max_tokens {
            return Err(AstError::LimitExceeded {
                reason: format!("token count exceeded hard limit of {max_tokens}"),
            });
        }

        // 3. Pattern metavariables (`$NAME`, `$_`, `$$$NAME`, `$$$`).
        if pattern_mode && byte == b'$' {
            if let Some((kind, end)) = try_scan_metavariable(source, cursor)? {
                push_token(&mut tokens, source, kind, cursor, end);
                cursor = end;
                continue;
            }
        }

        // 4. Balanced delimiters.
        if let Some(kind) = delimiter_token(byte) {
            let end = cursor.saturating_add(1);
            push_token(&mut tokens, source, kind, cursor, end);
            cursor = end;
            continue;
        }

        // 5. Language-specific string / raw string / regex / char / lifetime literals.
        if language.has_rust_raw_strings() {
            if let Some((kind, end, diag)) = try_scan_rust_prefixed_literal(source, cursor) {
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, kind, cursor, end);
                cursor = end;
                continue;
            }
        }
        if language.has_python_strings() {
            if let Some((end, diag)) = try_scan_python_string(source, cursor) {
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, TokenKind::String, cursor, end);
                cursor = end;
                continue;
            }
        }
        if language.has_cpp_raw_strings() {
            if let Some((end, diag)) = try_scan_cpp_raw_string(source, cursor) {
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, TokenKind::String, cursor, end);
                cursor = end;
                continue;
            }
        }
        if language.has_java_text_blocks()
            && bytes.get(cursor..cursor.saturating_add(3)) == Some(b"\"\"\"")
        {
            let (end, diag) = scan_triple_quoted_string(source, cursor, b'"', true);
            if let Some(msg) = diag {
                diagnostics.push(msg);
            }
            push_token(&mut tokens, source, TokenKind::String, cursor, end);
            cursor = end;
            continue;
        }
        if language.has_toml_strings() {
            if bytes.get(cursor..cursor.saturating_add(3)) == Some(b"\"\"\"") {
                let (end, diag) = scan_triple_quoted_string(source, cursor, b'"', true);
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, TokenKind::String, cursor, end);
                cursor = end;
                continue;
            }
            if bytes.get(cursor..cursor.saturating_add(3)) == Some(b"'''") {
                let (end, diag) = scan_triple_quoted_string(source, cursor, b'\'', false);
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, TokenKind::String, cursor, end);
                cursor = end;
                continue;
            }
            if byte == b'\'' {
                let (end, diag) = scan_quoted_string(source, cursor, b'\'', false, false);
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, TokenKind::String, cursor, end);
                cursor = end;
                continue;
            }
        }
        if language.has_go_raw_strings() && byte == b'`' {
            let (end, diag) = scan_go_raw_string(bytes, cursor);
            if let Some(msg) = diag {
                diagnostics.push(msg);
            }
            push_token(&mut tokens, source, TokenKind::String, cursor, end);
            cursor = end;
            continue;
        }
        if language.has_js_template_strings() && byte == b'`' {
            let (end, diag) = scan_js_template_string(source, cursor, 0);
            if let Some(msg) = diag {
                diagnostics.push(msg);
            }
            push_token(&mut tokens, source, TokenKind::String, cursor, end);
            cursor = end;
            continue;
        }
        if byte == b'"' {
            let allow_multiline = matches!(language, Language::Rust);
            let (end, diag) = scan_quoted_string(source, cursor, b'"', true, allow_multiline);
            if let Some(msg) = diag {
                diagnostics.push(msg);
            }
            push_token(&mut tokens, source, TokenKind::String, cursor, end);
            cursor = end;
            continue;
        }
        if byte == b'\'' {
            if language.has_rust_lifetimes() {
                let (kind, end, diag) = scan_rust_char_or_lifetime(source, cursor);
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, kind, cursor, end);
                cursor = end;
                continue;
            }
            if language.has_single_quoted_strings() {
                let (end, diag) = scan_quoted_string(source, cursor, b'\'', true, false);
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, TokenKind::String, cursor, end);
                cursor = end;
                continue;
            }
            if language.has_char_literals() {
                let (end, diag) = scan_quoted_string(source, cursor, b'\'', true, false);
                if let Some(msg) = diag {
                    diagnostics.push(msg);
                }
                push_token(&mut tokens, source, TokenKind::Char, cursor, end);
                cursor = end;
                continue;
            }
        }
        if language.has_js_regex_literals()
            && byte == b'/'
            && can_precede_js_regex(tokens.last())
            && !looks_like_jsx_tag_slash(tokens.last(), source, cursor)
        {
            if let Some(end) = try_scan_js_regex_literal(source, cursor) {
                push_token(&mut tokens, source, TokenKind::String, cursor, end);
                cursor = end;
                continue;
            }
        }

        // 6. Numbers.
        if byte.is_ascii_digit() {
            let end = scan_number(bytes, cursor, language);
            push_token(&mut tokens, source, TokenKind::Number, cursor, end);
            cursor = end;
            continue;
        }

        // 7. Identifiers (including Unicode letters; allow `$` in JS/TS/Java except where
        //    pattern mode should keep `$VAR` separable).
        if is_ident_start(source, cursor, language.allows_dollar_in_ident()) {
            let end = scan_ident(
                source,
                cursor,
                language.allows_dollar_in_ident() && !pattern_mode,
            );
            push_token(&mut tokens, source, TokenKind::Ident, cursor, end);
            cursor = end;
            continue;
        }

        // 8. Punctuation / operators.
        let end = scan_operator(source, cursor, language);
        push_token(&mut tokens, source, TokenKind::Punct, cursor, end);
        cursor = end;
    }

    Ok(LexOutput {
        tokens,
        diagnostics,
    })
}

fn push_token(tokens: &mut Vec<Token>, source: &str, kind: TokenKind, start: usize, end: usize) {
    let text = source.get(start..end).unwrap_or_default().to_owned();
    tokens.push(Token {
        kind,
        span: ByteSpan::new(start, end),
        text,
    });
}

const fn delimiter_token(byte: u8) -> Option<TokenKind> {
    match byte {
        b'(' => Some(TokenKind::OpenDelim(DelimKind::Paren)),
        b')' => Some(TokenKind::CloseDelim(DelimKind::Paren)),
        b'[' => Some(TokenKind::OpenDelim(DelimKind::Bracket)),
        b']' => Some(TokenKind::CloseDelim(DelimKind::Bracket)),
        b'{' => Some(TokenKind::OpenDelim(DelimKind::Brace)),
        b'}' => Some(TokenKind::CloseDelim(DelimKind::Brace)),
        _ => None,
    }
}

fn can_precede_js_regex(prev: Option<&Token>) -> bool {
    let Some(token) = prev else {
        return true;
    };
    match token.kind {
        TokenKind::OpenDelim(_) => true,
        TokenKind::Punct => !matches!(token.text.as_str(), "++" | "--"),
        TokenKind::Ident => matches!(
            token.text.as_str(),
            "return"
                | "case"
                | "throw"
                | "typeof"
                | "in"
                | "of"
                | "await"
                | "yield"
                | "new"
                | "delete"
                | "void"
                | "else"
                | "do"
        ),
        _ => false,
    }
}

/// Detect JSX/TSX closing-tag slashes (`</div>`, `</Foo.Bar>`, `</>`) and self-closing generic
/// tag slashes (`<Box<T> />`) so same-line JSX tags are not mis-lexed as JS regex literals.
fn looks_like_jsx_tag_slash(prev: Option<&Token>, source: &str, slash_pos: usize) -> bool {
    let Some(prev_tok) = prev else {
        return false;
    };
    if prev_tok.kind != TokenKind::Punct {
        return false;
    }
    let bytes = source.as_bytes();
    let after_slash = slash_pos.saturating_add(1);

    // Self-closing generic JSX element: `<Box<T> />` where `prev` is `>` and `/` is immediately
    // followed by `>` (not `/>/`).
    if prev_tok.text == ">"
        && bytes.get(after_slash) == Some(&b'>')
        && bytes.get(after_slash.saturating_add(1)) != Some(&b'/')
    {
        return true;
    }

    // Closing JSX tag `</Tag>` / `</Foo.Bar>` / fragment `</>`: requires adjacent `</`.
    if prev_tok.text != "<" || prev_tok.span.end != slash_pos {
        return false;
    }

    let mut cursor = after_slash;
    while matches!(bytes.get(cursor), Some(b' ' | b'\t')) {
        cursor = cursor.saturating_add(1);
    }
    if bytes.get(cursor) == Some(&b'>') {
        return true;
    }
    let Some(&first) = bytes.get(cursor) else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b'$')) {
        return false;
    }
    cursor = cursor.saturating_add(1);
    while let Some(&byte) = bytes.get(cursor) {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'-' | b'.' | b':') {
            cursor = cursor.saturating_add(1);
        } else {
            break;
        }
    }
    while matches!(bytes.get(cursor), Some(b' ' | b'\t')) {
        cursor = cursor.saturating_add(1);
    }
    bytes.get(cursor) == Some(&b'>')
}

fn is_ident_start(source: &str, cursor: usize, allow_dollar: bool) -> bool {
    let Some(ch) = source.get(cursor..).and_then(|rest| rest.chars().next()) else {
        return false;
    };
    ch == '_' || (allow_dollar && ch == '$') || ch.is_alphabetic()
}

fn scan_ident(source: &str, start: usize, allow_dollar: bool) -> usize {
    let mut cursor = advance_utf8_char(source, start);
    while let Some(ch) = source.get(cursor..).and_then(|rest| rest.chars().next()) {
        if ch == '_' || (allow_dollar && ch == '$') || ch.is_alphanumeric() {
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    cursor
}

/// Scan a pattern metavariable starting at `$`:
/// - `$$$NAME` (`NAME` = `[A-Z][A-Z0-9_]*`) -> [`TokenKind::MetaMulti`]
/// - `$$$` or `$$$_...` -> [`TokenKind::MetaMultiWildcard`]
/// - `$$NAME` -> error (invalid syntax; guide caller to `$NAME` or `$$$NAME`)
/// - `$NAME` (`NAME` = `[A-Z][A-Z0-9_]*`) -> [`TokenKind::MetaSingle`]
/// - `$_` or `$_...` -> [`TokenKind::MetaSingleWildcard`]
/// - Anything else (e.g., `$foo`, `$` alone) -> `Ok(None)` so literal JS/Rust tokens still work.
fn try_scan_metavariable(
    source: &str,
    start: usize,
) -> Result<Option<(TokenKind, usize)>, AstError> {
    let bytes = source.as_bytes();
    let rest = bytes.get(start..).unwrap_or_default();

    if rest.starts_with(b"$$$$") {
        return Err(AstError::InvalidPattern {
            reason: "invalid metavariable starting with `$$$$`; use `$NAME` or `$$$NAME`"
                .to_owned(),
        });
    }

    if rest.starts_with(b"$$$") {
        let name_start = start.saturating_add(3);
        let next = bytes.get(name_start).copied();
        match next {
            Some(byte) if byte.is_ascii_uppercase() => {
                let end = scan_metavar_ident_end(bytes, name_start)?;
                let raw_name = source.get(name_start..end).unwrap_or_default();
                let name = MetaVarName::parse(raw_name)?;
                return Ok(Some((TokenKind::MetaMulti(name), end)));
            }
            Some(b'_') => {
                let end = scan_metavar_ident_end(bytes, name_start)?;
                return Ok(Some((TokenKind::MetaMultiWildcard, end)));
            }
            Some(byte) if byte.is_ascii_lowercase() || byte.is_ascii_digit() => {
                return Err(AstError::InvalidPattern {
                    reason: format!(
                        "metavariable names must be UPPERCASE (e.g. `$$$ARGS`), found `{}`",
                        source
                            .get(start..start.saturating_add(16).min(source.len()))
                            .unwrap_or_default()
                    ),
                });
            }
            _ => {
                return Ok(Some((TokenKind::MetaMultiWildcard, name_start)));
            }
        }
    }

    if rest.starts_with(b"$$") {
        let after = start.saturating_add(2);
        if bytes
            .get(after)
            .is_some_and(|byte| byte.is_ascii_uppercase() || *byte == b'_')
        {
            return Err(AstError::InvalidPattern {
                reason: "invalid metavariable prefix `$$`; use `$NAME` for a single node or `$$$NAME` for zero-or-more nodes".to_owned(),
            });
        }
        return Ok(None);
    }

    let name_start = start.saturating_add(1);
    match bytes.get(name_start).copied() {
        Some(byte) if byte.is_ascii_uppercase() => {
            let end = scan_metavar_ident_end(bytes, name_start)?;
            let raw_name = source.get(name_start..end).unwrap_or_default();
            let name = MetaVarName::parse(raw_name)?;
            Ok(Some((TokenKind::MetaSingle(name), end)))
        }
        Some(b'_') => {
            let end = scan_metavar_ident_end(bytes, name_start)?;
            Ok(Some((TokenKind::MetaSingleWildcard, end)))
        }
        _ => Ok(None),
    }
}

fn scan_metavar_ident_end(bytes: &[u8], start: usize) -> Result<usize, AstError> {
    let mut cursor = start;
    while let Some(&byte) = bytes.get(cursor) {
        if byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_' {
            cursor = cursor.saturating_add(1);
        } else if byte.is_ascii_lowercase() {
            return Err(AstError::InvalidPattern {
                reason: "metavariable names must be UPPERCASE without attached lowercase suffixes (e.g. `$VAR`, `$$$ARGS`)".to_owned(),
            });
        } else {
            break;
        }
    }
    Ok(cursor)
}
