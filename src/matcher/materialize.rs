//! Bounded match and capture materialization helpers for [`super::MatchSearchCtx`] (`CS-37`).

use std::collections::BTreeMap;

use crate::{
    line_index::ByteSpan, pattern::MetaVarName, tree::TokenNode, workspace::MAX_AST_FILE_BYTES,
};

/// Maximum cumulative UTF-8 bytes materialized across match texts and captures in a single
/// [`super::find_in_source`] search (`CS-37`).
pub const MAX_MATERIALIZED_MATCH_BYTES: usize = MAX_AST_FILE_BYTES.saturating_mul(4);

const TRUNCATION_ELLIPSIS: &str = "…";

/// Controls how [`super::MatchSearchCtx`] materializes matched text and captures and enforces
/// cumulative byte budgets (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MatchMaterialization {
    /// Materialize full untruncated match texts and captures, failing closed with
    /// [`crate::AstError::LimitExceeded`] before allocating if cumulative bytes exceed
    /// `max_total_bytes`.
    Full { max_total_bytes: usize },
    /// Truncate each match's text and captures directly from borrowed source slices while
    /// enforcing a hard cumulative `max_total_bytes` ceiling.
    Truncated {
        max_text_bytes: usize,
        max_captures_total_bytes: usize,
        max_total_bytes: usize,
    },
}

pub(super) fn capture_slice<'src>(source: &'src str, slice: &[TokenNode]) -> &'src str {
    match (slice.first(), slice.last()) {
        (Some(first), Some(last)) => ByteSpan::new(first.span().start, last.span().end)
            .slice(source)
            .unwrap_or_default(),
        _ => "",
    }
}

pub(super) fn full_match_byte_size(
    source: &str,
    raw_text: &str,
    env: &BTreeMap<MetaVarName, &[TokenNode]>,
) -> Option<usize> {
    let mut total = raw_text.len();
    for (name, slice) in env {
        let cap_len = capture_slice(source, slice).len();
        total = total
            .checked_add(name.as_str().len())?
            .checked_add(cap_len)?;
    }
    Some(total)
}

pub(super) fn materialized_ast_match_bytes(
    text: &str,
    captures: &BTreeMap<MetaVarName, String>,
) -> Option<usize> {
    let mut total = text.len();
    for (name, val) in captures {
        total = total
            .checked_add(name.as_str().len())?
            .checked_add(val.len())?;
    }
    Some(total)
}

pub(super) fn materialize_captures(
    source: &str,
    env: &BTreeMap<MetaVarName, &[TokenNode]>,
) -> BTreeMap<MetaVarName, String> {
    let mut out = BTreeMap::new();
    for (name, slice) in env {
        out.insert(name.clone(), capture_slice(source, slice).to_owned());
    }
    out
}

pub(super) fn materialize_truncated_captures(
    source: &str,
    env: &BTreeMap<MetaVarName, &[TokenNode]>,
    max_text_bytes: usize,
    max_captures_total_bytes: usize,
) -> BTreeMap<MetaVarName, String> {
    let mut remaining = max_captures_total_bytes;
    let mut out = BTreeMap::new();
    for (name, slice) in env {
        let raw = capture_slice(source, slice);
        let per_cap = max_text_bytes.min(remaining);
        let bounded = truncate_utf8_with_ellipsis(raw, per_cap);
        remaining = remaining.saturating_sub(bounded.len());
        out.insert(name.clone(), bounded);
    }
    out
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes on a character boundary, appending `…`
/// (within `max_bytes` when `max_bytes >= 3`) whenever truncated (`CS-37`).
pub(crate) fn truncate_utf8_with_ellipsis(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    if max_bytes < TRUNCATION_ELLIPSIS.len() {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        return text.get(..end).unwrap_or_default().to_owned();
    }
    let mut end = max_bytes.saturating_sub(TRUNCATION_ELLIPSIS.len());
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = text.get(..end).unwrap_or_default();
    let mut out = String::with_capacity(prefix.len().saturating_add(TRUNCATION_ELLIPSIS.len()));
    out.push_str(prefix);
    out.push_str(TRUNCATION_ELLIPSIS);
    out
}
