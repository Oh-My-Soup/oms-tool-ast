//! Language-aware comment scanners (line comments, block comments, nested Rust block comments,
//! and hash comments).

/// Skip a `//` or `#` line comment starting at `start`, returning the byte offset of the
/// terminating newline (or EOF).
pub(crate) fn skip_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut cursor = start;
    while let Some(&byte) = bytes.get(cursor) {
        if byte == b'\n' {
            break;
        }
        cursor = cursor.saturating_add(1);
    }
    cursor
}

/// Skip a `/* ... */` block comment starting at `start` (which must point to `/*`).
///
/// When `nested` is `true` (Rust), tracks nested `/* ... */` pairs. Returns the byte offset
/// immediately after the closing `*/` (or EOF) and an optional diagnostic if unterminated.
pub(crate) fn skip_block_comment(
    bytes: &[u8],
    start: usize,
    nested: bool,
) -> (usize, Option<String>) {
    let mut cursor = start.saturating_add(2);
    let mut depth: usize = 1;

    while cursor < bytes.len() {
        let pair = (
            bytes.get(cursor).copied(),
            bytes.get(cursor.saturating_add(1)).copied(),
        );
        match pair {
            (Some(b'/'), Some(b'*')) if nested => {
                depth = depth.saturating_add(1);
                cursor = cursor.saturating_add(2);
            }
            (Some(b'*'), Some(b'/')) => {
                depth = depth.saturating_sub(1);
                cursor = cursor.saturating_add(2);
                if depth == 0 {
                    return (cursor, None);
                }
            }
            _ => {
                cursor = cursor.saturating_add(1);
            }
        }
    }

    (bytes.len(), Some("unterminated block comment".to_owned()))
}
