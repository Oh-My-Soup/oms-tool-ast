//! Language-aware literal scanners (strings, raw strings, triple-quoted strings, JS template
//! literals, JS regex literals, char/rune literals, Rust lifetimes, numbers, and operators).

use crate::{language::Language, lexer::TokenKind};

/// Maximum number of `#` delimiters accepted on a Rust raw string (`CS-37`).
const MAX_RAW_STRING_HASHES: usize = 256;

/// Maximum delimiter length in a C++ raw string `R"delim(...)delim"` (`CS-37`).
const MAX_CPP_RAW_DELIM_BYTES: usize = 16;

/// Maximum nested `${ ... }` interpolation depth inside JS/TS template strings (`CS-37`).
const MAX_TEMPLATE_INTERP_DEPTH: usize = 64;

/// Advance `cursor` past one UTF-8 character in `source`.
pub(crate) fn advance_utf8_char(source: &str, cursor: usize) -> usize {
    source
        .get(cursor..)
        .and_then(|rest| rest.chars().next())
        .map_or(source.len(), |ch| cursor.saturating_add(ch.len_utf8()))
}

/// Scan a single- or double-quoted string starting at `start` (pointing at opening `quote`).
pub(crate) fn scan_quoted_string(
    source: &str,
    start: usize,
    quote: u8,
    allow_escapes: bool,
    allow_multiline: bool,
) -> (usize, Option<String>) {
    let bytes = source.as_bytes();
    let mut cursor = start.saturating_add(1);

    while let Some(&byte) = bytes.get(cursor) {
        if allow_escapes && byte == b'\\' {
            let after_slash = cursor.saturating_add(1);
            if after_slash >= bytes.len() {
                return (bytes.len(), Some("unterminated string escape".to_owned()));
            }
            cursor = advance_utf8_char(source, after_slash);
            continue;
        }
        if byte == quote {
            return (cursor.saturating_add(1), None);
        }
        if !allow_multiline && byte == b'\n' {
            return (cursor, Some("unterminated string literal".to_owned()));
        }
        cursor = cursor.saturating_add(1);
    }

    (bytes.len(), Some("unterminated string literal".to_owned()))
}

/// Scan a triple-quoted string (`"""..."""` or `'''...'''`) starting at the first quote byte.
pub(crate) fn scan_triple_quoted_string(
    source: &str,
    start: usize,
    quote: u8,
    allow_escapes: bool,
) -> (usize, Option<String>) {
    let bytes = source.as_bytes();
    let mut cursor = start.saturating_add(3);
    let needle = [quote, quote, quote];

    while cursor < bytes.len() {
        let Some(&byte) = bytes.get(cursor) else {
            break;
        };
        if allow_escapes && byte == b'\\' {
            let after_slash = cursor.saturating_add(1);
            if after_slash >= bytes.len() {
                return (
                    bytes.len(),
                    Some("unterminated multiline string escape".to_owned()),
                );
            }
            cursor = advance_utf8_char(source, after_slash);
            continue;
        }
        if bytes.get(cursor..cursor.saturating_add(3)) == Some(needle.as_slice()) {
            return (cursor.saturating_add(3), None);
        }
        cursor = cursor.saturating_add(1);
    }

    (
        bytes.len(),
        Some("unterminated multiline string literal".to_owned()),
    )
}

/// Try scanning a Rust raw/byte/c string starting at `start` (`r"..."`, `r#"..."#`, `br#"..."#`,
/// `cr#"..."#`, `b"..."`, `c"..."`, `b'x'`).
pub(crate) fn try_scan_rust_prefixed_literal(
    source: &str,
    start: usize,
) -> Option<(TokenKind, usize, Option<String>)> {
    let bytes = source.as_bytes();
    let first = bytes.get(start).copied()?;
    let second = bytes.get(start.saturating_add(1)).copied();

    // Byte char literal `b'x'`
    if first == b'b' && second == Some(b'\'') {
        let (end, diag) = scan_quoted_string(source, start.saturating_add(1), b'\'', true, false);
        return Some((TokenKind::Char, end, diag));
    }

    // Byte or C regular string `b"..."` / `c"..."`
    if matches!(first, b'b' | b'c') && second == Some(b'"') {
        let (end, diag) = scan_quoted_string(source, start.saturating_add(1), b'"', true, true);
        return Some((TokenKind::String, end, diag));
    }

    // Raw string: `r`, `br`, or `cr` followed by 0..=MAX_RAW_STRING_HASHES `#` and `"`
    let hash_start = if first == b'r' {
        start.saturating_add(1)
    } else if matches!(first, b'b' | b'c') && second == Some(b'r') {
        start.saturating_add(2)
    } else {
        return None;
    };

    let mut cursor = hash_start;
    let mut hashes: usize = 0;
    while bytes.get(cursor) == Some(&b'#') && hashes < MAX_RAW_STRING_HASHES {
        hashes = hashes.saturating_add(1);
        cursor = cursor.saturating_add(1);
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }

    // Move past opening `"` and scan for closing `"` + `hashes` `#` bytes.
    cursor = cursor.saturating_add(1);
    while cursor < bytes.len() {
        if bytes.get(cursor) == Some(&b'"') {
            let mut matched_hashes: usize = 0;
            let mut probe = cursor.saturating_add(1);
            while matched_hashes < hashes && bytes.get(probe) == Some(&b'#') {
                matched_hashes = matched_hashes.saturating_add(1);
                probe = probe.saturating_add(1);
            }
            if matched_hashes == hashes {
                return Some((TokenKind::String, probe, None));
            }
        }
        cursor = cursor.saturating_add(1);
    }

    Some((
        TokenKind::String,
        bytes.len(),
        Some("unterminated Rust raw string literal".to_owned()),
    ))
}

/// Try scanning a Python string literal with optional 1- or 2-letter prefix (`r`, `f`, `b`, `u`,
/// `rb`, `br`, `rf`, `fr`, case-insensitive) and single or triple quotes.
pub(crate) fn try_scan_python_string(
    source: &str,
    start: usize,
) -> Option<(usize, Option<String>)> {
    let bytes = source.as_bytes();
    let quote_pos = python_string_quote_offset(bytes, start)?;
    let quote = bytes.get(quote_pos).copied()?;
    let is_triple =
        bytes.get(quote_pos..quote_pos.saturating_add(3)) == Some([quote, quote, quote].as_slice());

    if is_triple {
        Some(scan_triple_quoted_string(source, quote_pos, quote, true))
    } else {
        Some(scan_quoted_string(source, quote_pos, quote, true, false))
    }
}

fn python_string_quote_offset(bytes: &[u8], start: usize) -> Option<usize> {
    let first = bytes.get(start).copied()?;
    if matches!(first, b'"' | b'\'') {
        return Some(start);
    }
    let first_low = first.to_ascii_lowercase();
    let second = bytes.get(start.saturating_add(1)).copied()?;
    if matches!(first_low, b'r' | b'u' | b'b' | b'f') && matches!(second, b'"' | b'\'') {
        return Some(start.saturating_add(1));
    }
    let second_low = second.to_ascii_lowercase();
    let third = bytes.get(start.saturating_add(2)).copied()?;
    if matches!(
        (first_low, second_low),
        (b'r', b'b' | b'f') | (b'b' | b'f', b'r')
    ) && matches!(third, b'"' | b'\'')
    {
        return Some(start.saturating_add(2));
    }
    None
}

/// Try scanning a C++ raw string `R"delim(...)delim"` (with optional encoding prefix `u8`, `u`,
/// `U`, `L`).
pub(crate) fn try_scan_cpp_raw_string(
    source: &str,
    start: usize,
) -> Option<(usize, Option<String>)> {
    let bytes = source.as_bytes();
    let quote_pos = if bytes.get(start..start.saturating_add(2)) == Some(b"R\"") {
        start.saturating_add(1)
    } else if bytes.get(start..start.saturating_add(4)) == Some(b"u8R\"") {
        start.saturating_add(3)
    } else if matches!(bytes.get(start), Some(b'u' | b'U' | b'L'))
        && bytes.get(start.saturating_add(1)..start.saturating_add(3)) == Some(b"R\"")
    {
        start.saturating_add(2)
    } else {
        return None;
    };

    let delim_start = quote_pos.saturating_add(1);
    let mut cursor = delim_start;
    while let Some(&byte) = bytes.get(cursor) {
        if byte == b'(' {
            break;
        }
        if cursor.saturating_sub(delim_start) >= MAX_CPP_RAW_DELIM_BYTES
            || byte.is_ascii_whitespace()
            || matches!(byte, b')' | b'\\')
        {
            return None;
        }
        cursor = cursor.saturating_add(1);
    }
    if bytes.get(cursor) != Some(&b'(') {
        return None;
    }

    let delim = bytes.get(delim_start..cursor).unwrap_or_default();
    cursor = cursor.saturating_add(1);
    while cursor < bytes.len() {
        if bytes.get(cursor) == Some(&b')') {
            let after_paren = cursor.saturating_add(1);
            let delim_end = after_paren.saturating_add(delim.len());
            if bytes.get(after_paren..delim_end) == Some(delim)
                && bytes.get(delim_end) == Some(&b'"')
            {
                return Some((delim_end.saturating_add(1), None));
            }
        }
        cursor = cursor.saturating_add(1);
    }

    Some((
        bytes.len(),
        Some("unterminated C++ raw string literal".to_owned()),
    ))
}

/// Scan a Go backtick raw string `` `...` `` (multiline, no escapes).
pub(crate) fn scan_go_raw_string(bytes: &[u8], start: usize) -> (usize, Option<String>) {
    let mut cursor = start.saturating_add(1);
    while let Some(&byte) = bytes.get(cursor) {
        if byte == b'`' {
            return (cursor.saturating_add(1), None);
        }
        cursor = cursor.saturating_add(1);
    }
    (
        bytes.len(),
        Some("unterminated Go raw string literal".to_owned()),
    )
}

/// Scan a JS/TS template literal `` `...` ``, tracking balanced `${ ... }` interpolation braces
/// (including nested strings, comments, and nested template strings) up to
/// [`MAX_TEMPLATE_INTERP_DEPTH`].
pub(crate) fn scan_js_template_string(
    source: &str,
    start: usize,
    depth: usize,
) -> (usize, Option<String>) {
    if depth >= MAX_TEMPLATE_INTERP_DEPTH {
        return (
            source.len(),
            Some("template literal interpolation nesting limit exceeded".to_owned()),
        );
    }
    let bytes = source.as_bytes();
    let mut cursor = start.saturating_add(1);

    while let Some(&byte) = bytes.get(cursor) {
        if byte == b'\\' {
            let after_slash = cursor.saturating_add(1);
            if after_slash >= bytes.len() {
                return (
                    bytes.len(),
                    Some("unterminated template string escape".to_owned()),
                );
            }
            cursor = advance_utf8_char(source, after_slash);
            continue;
        }
        if byte == b'`' {
            return (cursor.saturating_add(1), None);
        }
        if byte == b'$' && bytes.get(cursor.saturating_add(1)) == Some(&b'{') {
            let (after_expr, diag) =
                scan_js_template_interpolation(source, cursor.saturating_add(2), depth);
            if diag.is_some() {
                return (after_expr, diag);
            }
            cursor = after_expr;
            continue;
        }
        cursor = cursor.saturating_add(1);
    }

    (
        bytes.len(),
        Some("unterminated JS/TS template literal".to_owned()),
    )
}

fn scan_js_template_interpolation(
    source: &str,
    start: usize,
    depth: usize,
) -> (usize, Option<String>) {
    let bytes = source.as_bytes();
    let mut cursor = start;
    let mut brace_depth: usize = 1;

    while let Some(&byte) = bytes.get(cursor) {
        match byte {
            b'{' => {
                brace_depth = brace_depth.saturating_add(1);
                cursor = cursor.saturating_add(1);
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                cursor = cursor.saturating_add(1);
                if brace_depth == 0 {
                    return (cursor, None);
                }
            }
            b'"' | b'\'' => {
                let (end, diag) = scan_quoted_string(source, cursor, byte, true, false);
                if diag.is_some() {
                    return (end, diag);
                }
                cursor = end;
            }
            b'`' => {
                let (end, diag) = scan_js_template_string(source, cursor, depth.saturating_add(1));
                if diag.is_some() {
                    return (end, diag);
                }
                cursor = end;
            }
            b'/' if bytes.get(cursor.saturating_add(1)) == Some(&b'/') => {
                cursor = crate::lexer::comments::skip_line_comment(bytes, cursor);
            }
            b'/' if bytes.get(cursor.saturating_add(1)) == Some(&b'*') => {
                let (end, diag) = crate::lexer::comments::skip_block_comment(bytes, cursor, false);
                if diag.is_some() {
                    return (end, diag);
                }
                cursor = end;
            }
            _ => {
                cursor = cursor.saturating_add(1);
            }
        }
    }

    (
        bytes.len(),
        Some("unterminated `${...}` interpolation in template literal".to_owned()),
    )
}

/// Try scanning a JS/TS regex literal `/body/flags` on a single line. Returns `None` if no closing
/// `/` occurs before newline/EOF so the caller can fall back to `/` punctuation.
pub(crate) fn try_scan_js_regex_literal(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut cursor = start.saturating_add(1);
    let mut in_char_class = false;
    let mut saw_body = false;

    while let Some(&byte) = bytes.get(cursor) {
        if matches!(byte, b'\n' | b'\r') {
            return None;
        }
        if byte == b'\\' {
            let after_slash = cursor.saturating_add(1);
            if matches!(bytes.get(after_slash), None | Some(b'\n' | b'\r')) {
                return None;
            }
            saw_body = true;
            cursor = advance_utf8_char(source, after_slash);
            continue;
        }
        if in_char_class {
            if byte == b']' {
                in_char_class = false;
            }
            saw_body = true;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if byte == b'[' {
            in_char_class = true;
            saw_body = true;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if byte == b'/' {
            if !saw_body {
                return None;
            }
            cursor = cursor.saturating_add(1);
            while bytes.get(cursor).is_some_and(u8::is_ascii_alphabetic) {
                cursor = cursor.saturating_add(1);
            }
            return Some(cursor);
        }
        saw_body = true;
        cursor = cursor.saturating_add(1);
    }

    None
}

/// Scan a Rust char literal (`'a'`, `'\n'`, `'\u{1F600}'`) or lifetime (`'a`, `'static`, `'_`).
pub(crate) fn scan_rust_char_or_lifetime(
    source: &str,
    start: usize,
) -> (TokenKind, usize, Option<String>) {
    let bytes = source.as_bytes();
    let after_quote = start.saturating_add(1);

    // Escaped char literal: `'\n'`, `'\''`, `'\x7f'`, `'\u{...}'`
    if bytes.get(after_quote) == Some(&b'\\') {
        let mut cursor = after_quote.saturating_add(1);
        if let Some(&esc) = bytes.get(cursor) {
            cursor = advance_utf8_char(source, cursor);
            if esc == b'x' {
                cursor = cursor.saturating_add(2).min(bytes.len());
            } else if esc == b'u' && bytes.get(cursor) == Some(&b'{') {
                while let Some(&byte) = bytes.get(cursor) {
                    cursor = cursor.saturating_add(1);
                    if byte == b'}' || byte == b'\n' {
                        break;
                    }
                }
            }
        }
        if bytes.get(cursor) == Some(&b'\'') {
            return (TokenKind::Char, cursor.saturating_add(1), None);
        }
        let (end, diag) = scan_quoted_string(source, start, b'\'', true, false);
        return (TokenKind::Char, end, diag);
    }

    // Single non-newline UTF-8 char immediately followed by closing `'` -> Char literal.
    if let Some(ch) = source
        .get(after_quote..)
        .and_then(|rest| rest.chars().next())
    {
        if !matches!(ch, '\'' | '\n' | '\r') {
            let after_char = after_quote.saturating_add(ch.len_utf8());
            if bytes.get(after_char) == Some(&b'\'') {
                return (TokenKind::Char, after_char.saturating_add(1), None);
            }
        }
    }

    // Otherwise check for a Rust lifetime: `'ident` or `'_`.
    if bytes
        .get(after_quote)
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
    {
        let mut cursor = after_quote.saturating_add(1);
        while bytes
            .get(cursor)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            cursor = cursor.saturating_add(1);
        }
        return (TokenKind::Lifetime, cursor, None);
    }

    (TokenKind::Punct, after_quote, None)
}

/// Scan a numeric literal (decimal, hex, binary, octal, float, underscore separators, C++14/C23
/// single-quote digit separators, and optional type suffix) starting at `start` (pointing at an
/// ASCII digit).
pub(crate) fn scan_number(bytes: &[u8], start: usize, language: Language) -> usize {
    let allow_quote_sep = matches!(language, Language::Cpp | Language::CLang);
    let mut cursor = start;

    // Hex / binary / octal prefix: `0x`, `0b`, `0o`.
    if bytes.get(cursor) == Some(&b'0') {
        match bytes.get(cursor.saturating_add(1)) {
            Some(b'x' | b'X') => {
                cursor = consume_radix_digits(
                    bytes,
                    cursor.saturating_add(2),
                    allow_quote_sep,
                    u8::is_ascii_hexdigit,
                );
                return consume_number_suffix(bytes, cursor);
            }
            Some(b'b' | b'B') => {
                cursor = consume_radix_digits(
                    bytes,
                    cursor.saturating_add(2),
                    allow_quote_sep,
                    |byte| matches!(*byte, b'0' | b'1'),
                );
                return consume_number_suffix(bytes, cursor);
            }
            Some(b'o' | b'O') => {
                cursor = consume_radix_digits(
                    bytes,
                    cursor.saturating_add(2),
                    allow_quote_sep,
                    |byte| matches!(*byte, b'0'..=b'7'),
                );
                return consume_number_suffix(bytes, cursor);
            }
            _ => {}
        }
    }

    cursor = consume_radix_digits(bytes, cursor, allow_quote_sep, u8::is_ascii_digit);

    // Decimal fraction only when `.` is followed by a digit (avoids swallowing `0..10` or `1.abs()`).
    if bytes.get(cursor) == Some(&b'.')
        && bytes
            .get(cursor.saturating_add(1))
            .is_some_and(u8::is_ascii_digit)
    {
        cursor = consume_radix_digits(
            bytes,
            cursor.saturating_add(1),
            allow_quote_sep,
            u8::is_ascii_digit,
        );
    }

    // Optional exponent `e+10` / `E-3` (with optional C++14 digit separators like `1e+1'0`).
    if matches!(bytes.get(cursor), Some(b'e' | b'E')) {
        let mut exp_cursor = cursor.saturating_add(1);
        if matches!(bytes.get(exp_cursor), Some(b'+' | b'-')) {
            exp_cursor = exp_cursor.saturating_add(1);
        }
        if bytes.get(exp_cursor).is_some_and(u8::is_ascii_digit) {
            cursor = consume_radix_digits(bytes, exp_cursor, allow_quote_sep, u8::is_ascii_digit);
        }
    }

    consume_number_suffix(bytes, cursor)
}

fn consume_radix_digits<F>(bytes: &[u8], start: usize, allow_quote_sep: bool, is_digit: F) -> usize
where
    F: Fn(&u8) -> bool,
{
    let mut cursor = start;
    while let Some(byte) = bytes.get(cursor) {
        if is_digit(byte) || *byte == b'_' {
            cursor = cursor.saturating_add(1);
        } else if allow_quote_sep
            && *byte == b'\''
            && bytes.get(cursor.saturating_add(1)).is_some_and(&is_digit)
        {
            cursor = cursor.saturating_add(2);
        } else {
            break;
        }
    }
    cursor
}

fn consume_number_suffix(bytes: &[u8], start: usize) -> usize {
    let mut cursor = start;
    while bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        cursor = cursor.saturating_add(1);
    }
    cursor
}

/// Match the longest multi-character operator valid for `language` at `start`, falling back to a
/// single ASCII punctuation byte (or one UTF-8 character).
pub(crate) fn scan_operator(source: &str, start: usize, language: Language) -> usize {
    let rest = source.get(start..).unwrap_or_default();
    let multi_ops: &[&str] = match language {
        Language::Rust => &[
            "..=", "<<=", ">>=", "::", "->", "=>", "..", "==", "!=", "<=", ">=", "&&", "||", "+=",
            "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
        ],
        Language::TypeScript | Language::JavaScript => &[
            ">>>=", "===", "!==", ">>>", "**=", "&&=", "||=", "??=", "<<=", ">>=", "...", "=>",
            "?.", "??", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "**", "+=", "-=", "*=",
            "/=", "%=", "&=", "|=", "^=", "<<", ">>",
        ],
        Language::Python => &[
            "**=", "//=", "<<=", ">>=", "...", "->", ":=", "**", "//", "==", "!=", "<=", ">=",
            "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=", "<<", ">>",
        ],
        Language::Go => &[
            "&^=", "<<=", ">>=", "...", ":=", "<-", "&^", "==", "!=", "<=", ">=", "&&", "||", "++",
            "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
        ],
        Language::CLang | Language::Cpp | Language::Java => &[
            ">>>=", "->*", "...", "<<=", ">>=", ">>>", "<=>", "::", "->", ".*", "==", "!=", "<=",
            ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<",
            ">>",
        ],
        Language::Json | Language::Toml => &[],
    };

    for op in multi_ops {
        if rest.starts_with(op) {
            return start.saturating_add(op.len());
        }
    }

    advance_utf8_char(source, start)
}
