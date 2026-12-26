//! Structural AST rewrite staging, overlap detection, metavariable substitution, and compact
//! unified diff generation.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::{
    error::AstError,
    language::Language,
    line_index::{ByteSpan, LineIndex, SourceSpan},
    matcher::{MAX_MATCH_STEPS_PER_FILE, MatchMaterialization, find_in_tree},
    pattern::{CompiledPattern, ReplacementTemplate},
    tree::parse_source_tree,
    workspace::MAX_AST_FILE_BYTES,
};

/// Context lines rendered around each changed hunk in unified diffs.
const DIFF_CONTEXT_LINES: usize = 3;

/// Maximum LCS dynamic-programming cell budget before falling back to linear diff (`CS-37`).
const MAX_DIFF_LCS_CELLS: usize = 1_000_000;

/// Maximum cumulative candidate replacement bytes accumulated while staging a single file
/// across multiple rules (`CS-37`).
const MAX_CANDIDATE_REPLACEMENT_BYTES: usize = MAX_AST_FILE_BYTES * 4;

/// Compiled structural rewrite rule pairing a [`CompiledPattern`] with its validated
/// [`ReplacementTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteRule {
    /// Compiled pattern to match.
    pub pattern: CompiledPattern,
    /// Validated replacement template with metavariable references.
    pub template: ReplacementTemplate,
}

impl RewriteRule {
    /// Compile `(pattern, replacement)` for `language`, failing closed on invalid patterns or
    /// unbound metavariables in `replacement`.
    pub fn compile(pattern: &str, replacement: &str, language: Language) -> Result<Self, AstError> {
        let compiled_pattern = CompiledPattern::compile(pattern, language)?;
        let compiled_template = ReplacementTemplate::compile(replacement, &compiled_pattern)?;
        Ok(Self {
            pattern: compiled_pattern,
            template: compiled_template,
        })
    }
}

/// Options controlling structural rewriting of a single source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewriteOptions {
    /// Maximum replacements permitted in this rewrite pass (`CS-37`).
    pub max_replacements: usize,
    /// Maximum UTF-8 byte length permitted for the rewritten file output (capped at
    /// [`MAX_AST_FILE_BYTES`], `CS-37`).
    pub max_output_bytes: usize,
    /// When `true`, drop matches that overlap an already-accepted replacement instead of failing
    /// with [`AstError::OverlappingEdits`].
    pub skip_overlaps: bool,
    /// When `true`, return [`AstError::ParseError`] if the source has lexer/delimiter syntax
    /// errors instead of skipping with a warning.
    pub fail_on_parse_error: bool,
}

impl Default for RewriteOptions {
    fn default() -> Self {
        Self {
            max_replacements: 1_000,
            max_output_bytes: MAX_AST_FILE_BYTES,
            skip_overlaps: false,
            fail_on_parse_error: false,
        }
    }
}

/// A single concrete replacement applied to a source buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replacement {
    /// Exact byte and 1-based line/column span replaced.
    pub span: SourceSpan,
    /// Original matched source slice.
    pub before: String,
    /// Substituted replacement text.
    pub after: String,
}

/// Outcome of rewriting a single in-memory source string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteSourceReport {
    /// Replacements ordered by `(byte_start, byte_end)`.
    pub replacements: Vec<Replacement>,
    /// Rewritten full source text (identical to input when `replacements` is empty).
    pub rewritten: String,
    /// Whether `max_replacements` stopped collecting further replacements.
    pub limit_reached: bool,
    /// Parse or syntax warnings recorded for this source.
    pub warnings: Vec<String>,
}

/// Stage and render all `rules` against `source` (parsed as `language`).
///
/// Identical edits produced by multiple rules at the exact same span collapse deterministically;
/// divergent overlapping spans fail closed with [`AstError::OverlappingEdits`] unless
/// [`RewriteOptions::skip_overlaps`] is `true`.
pub fn rewrite_source(
    path_label: &str,
    source: &str,
    language: Language,
    rules: &[RewriteRule],
    options: RewriteOptions,
) -> Result<RewriteSourceReport, AstError> {
    let tree = parse_source_tree(source, language)?;
    if tree.has_errors() {
        let joined = tree.diagnostics.join("; ");
        if options.fail_on_parse_error {
            return Err(AstError::ParseError {
                path: path_label.to_owned(),
                reason: joined,
            });
        }
        return Ok(RewriteSourceReport {
            replacements: Vec::new(),
            rewritten: source.to_owned(),
            limit_reached: false,
            warnings: vec![format!(
                "{path_label}: parse error ({joined}); skipped rewrite"
            )],
        });
    }

    let line_index = LineIndex::new(source);
    let max_output_bytes = options.max_output_bytes.min(MAX_AST_FILE_BYTES);
    let candidate_bytes_cap = max_output_bytes
        .saturating_mul(4)
        .min(MAX_CANDIDATE_REPLACEMENT_BYTES);
    let mut candidates: Vec<Replacement> = Vec::new();
    let mut candidate_bytes: usize = 0;
    let mut limit_reached = false;
    let line_ending = main_line_ending(source);

    for rule in rules {
        let template = rule.template.with_line_ending(line_ending);
        let search_cap = options.max_replacements.saturating_add(1);
        let remaining_match_budget = candidate_bytes_cap.saturating_sub(candidate_bytes);
        let found = find_in_tree(
            source,
            &tree,
            &line_index,
            &rule.pattern,
            search_cap,
            MatchMaterialization::Full {
                max_total_bytes: remaining_match_budget,
            },
        )?;
        if found.steps_exhausted {
            return Err(AstError::LimitExceeded {
                reason: format!(
                    "{path_label}: matcher step budget ({MAX_MATCH_STEPS_PER_FILE}) exhausted; aborted rewrite to prevent partial edit"
                ),
            });
        }
        if found.limit_reached {
            limit_reached = true;
        }
        for matched in found.matches {
            let after = template.render_bounded(&matched.captures, max_output_bytes)?;
            candidate_bytes = candidate_bytes
                .checked_add(after.len())
                .and_then(|acc| acc.checked_add(matched.text.len()))
                .filter(|&total| total <= candidate_bytes_cap)
                .ok_or_else(|| AstError::LimitExceeded {
                    reason: format!(
                        "{path_label}: staged replacement bytes exceeded budget of {candidate_bytes_cap} bytes"
                    ),
                })?;
            candidates.push(Replacement {
                span: matched.span,
                before: matched.text,
                after,
            });
        }
    }

    candidates.sort_by(|left, right| {
        left.span
            .bytes
            .start
            .cmp(&right.span.bytes.start)
            .then_with(|| left.span.bytes.end.cmp(&right.span.bytes.end))
    });

    // Collapse identical replacements at the exact same span while preserving first-rule order.
    let mut deduped: Vec<Replacement> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let is_exact_dup = deduped
            .iter()
            .rev()
            .take_while(|prev| prev.span.bytes == candidate.span.bytes)
            .any(|prev| prev.after == candidate.after);
        if !is_exact_dup {
            deduped.push(candidate);
        }
    }

    let mut accepted: Vec<Replacement> = Vec::with_capacity(deduped.len());
    let mut prev_span: Option<ByteSpan> = None;

    for candidate in deduped {
        if let Some(prev) = prev_span {
            if candidate.span.bytes.start < prev.end {
                if options.skip_overlaps {
                    continue;
                }
                return Err(AstError::OverlappingEdits {
                    path: path_label.to_owned(),
                    first_start: prev.start,
                    first_end: prev.end,
                    second_start: candidate.span.bytes.start,
                    second_end: candidate.span.bytes.end,
                });
            }
        }
        if accepted.len() >= options.max_replacements {
            limit_reached = true;
            break;
        }
        prev_span = Some(candidate.span.bytes);
        accepted.push(candidate);
    }

    let rewritten =
        apply_non_overlapping_replacements(path_label, source, &accepted, max_output_bytes)?;
    Ok(RewriteSourceReport {
        replacements: accepted,
        rewritten,
        limit_reached,
        warnings: Vec::new(),
    })
}

/// The line ending that most lines of `source` have.
fn main_line_ending(source: &str) -> &'static str {
    let all = source.matches('\n').count();
    let with_carriage_return = source.matches("\r\n").count();
    if with_carriage_return > all.saturating_sub(with_carriage_return) {
        "\r\n"
    } else {
        "\n"
    }
}

fn apply_non_overlapping_replacements(
    path_label: &str,
    source: &str,
    replacements: &[Replacement],
    max_output_bytes: usize,
) -> Result<String, AstError> {
    if replacements.is_empty() {
        return Ok(source.to_owned());
    }

    // Pre-compute final byte size with checked arithmetic before allocating (`CS-36`, `CS-37`).
    let mut final_len: usize = 0;
    let mut probe_cursor: usize = 0;
    for replacement in replacements {
        let start = replacement.span.bytes.start;
        let end = replacement.span.bytes.end;
        if start < probe_cursor
            || end > source.len()
            || !source.is_char_boundary(start)
            || !source.is_char_boundary(end)
        {
            return Err(AstError::InvalidPattern {
                reason: format!("computed replacement range {start}..{end} is out of bounds"),
            });
        }
        let prefix_len = start.saturating_sub(probe_cursor);
        final_len = final_len
            .checked_add(prefix_len)
            .and_then(|acc| acc.checked_add(replacement.after.len()))
            .filter(|&len| len <= max_output_bytes)
            .ok_or_else(|| AstError::LimitExceeded {
                reason: format!(
                    "{path_label}: rewritten file size exceeds maximum of {max_output_bytes} bytes"
                ),
            })?;
        probe_cursor = end;
    }
    let tail_len = source.len().saturating_sub(probe_cursor);
    final_len = final_len
        .checked_add(tail_len)
        .filter(|&len| len <= max_output_bytes)
        .ok_or_else(|| AstError::LimitExceeded {
            reason: format!(
                "{path_label}: rewritten file size exceeds maximum of {max_output_bytes} bytes"
            ),
        })?;

    let mut output = String::with_capacity(final_len);
    let mut cursor: usize = 0;

    for replacement in replacements {
        let start = replacement.span.bytes.start;
        let end = replacement.span.bytes.end;
        if let Some(prefix) = source.get(cursor..start) {
            output.push_str(prefix);
        }
        output.push_str(&replacement.after);
        cursor = end;
    }

    if let Some(tail) = source.get(cursor..) {
        output.push_str(tail);
    }
    Ok(output)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'line> {
    Equal(&'line str),
    Delete(&'line str),
    Insert(&'line str),
}

/// Generate a compact unified diff (`--- a/{path}`, `+++ b/{path}`) between `old_text` and
/// `new_text`. Returns an empty string when the texts are identical.
pub fn unified_diff(path: &str, old_text: &str, new_text: &str) -> String {
    if old_text == new_text {
        return String::new();
    }

    let old_lines = split_diff_lines(old_text);
    let new_lines = split_diff_lines(new_text);
    let ops = compute_diff_ops(&old_lines, &new_lines);

    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(DIFF_CONTEXT_LINES);
        let end = idx
            .saturating_add(DIFF_CONTEXT_LINES)
            .saturating_add(1)
            .min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut old_coords = Vec::with_capacity(ops.len().saturating_add(1));
    let mut new_coords = Vec::with_capacity(ops.len().saturating_add(1));
    let mut old_line_no: usize = 1;
    let mut new_line_no: usize = 1;
    for op in &ops {
        old_coords.push(old_line_no);
        new_coords.push(new_line_no);
        match op {
            DiffOp::Equal(_) => {
                old_line_no = old_line_no.saturating_add(1);
                new_line_no = new_line_no.saturating_add(1);
            }
            DiffOp::Delete(_) => {
                old_line_no = old_line_no.saturating_add(1);
            }
            DiffOp::Insert(_) => {
                new_line_no = new_line_no.saturating_add(1);
            }
        }
    }
    old_coords.push(old_line_no);
    new_coords.push(new_line_no);

    let mut out = String::new();
    push_fmt(&mut out, format_args!("--- a/{path}\n"));
    push_fmt(&mut out, format_args!("+++ b/{path}\n"));

    for (start, end) in ranges {
        let old_start = old_coords.get(start).copied().unwrap_or(1);
        let new_start = new_coords.get(start).copied().unwrap_or(1);
        let old_end = old_coords.get(end).copied().unwrap_or(old_start);
        let new_end = new_coords.get(end).copied().unwrap_or(new_start);
        let old_count = old_end.saturating_sub(old_start);
        let new_count = new_end.saturating_sub(new_start);
        push_fmt(
            &mut out,
            format_args!("@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"),
        );
        for op in ops.get(start..end).unwrap_or_default() {
            match op {
                DiffOp::Equal(line) => push_fmt(&mut out, format_args!(" {line}\n")),
                DiffOp::Delete(line) => push_fmt(&mut out, format_args!("-{line}\n")),
                DiffOp::Insert(line) => push_fmt(&mut out, format_args!("+{line}\n")),
            }
        }
    }

    out
}

fn push_fmt(out: &mut String, args: std::fmt::Arguments<'_>) {
    if out.write_fmt(args).is_err() {
        // Formatting into an in-memory `String` is infallible.
    }
}

fn split_diff_lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

fn compute_diff_ops<'line>(old: &[&'line str], new: &[&'line str]) -> Vec<DiffOp<'line>> {
    let prefix = old
        .iter()
        .zip(new.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let old_rem = old.get(prefix..).unwrap_or_default();
    let new_rem = new.get(prefix..).unwrap_or_default();
    let suffix = old_rem
        .iter()
        .rev()
        .zip(new_rem.iter().rev())
        .take_while(|(left, right)| left == right)
        .count();

    let old_mid = old_rem
        .get(..old_rem.len().saturating_sub(suffix))
        .unwrap_or_default();
    let new_mid = new_rem
        .get(..new_rem.len().saturating_sub(suffix))
        .unwrap_or_default();

    let mut ops = Vec::with_capacity(old.len().saturating_add(new.len()));
    for &line in old.get(..prefix).unwrap_or_default() {
        ops.push(DiffOp::Equal(line));
    }

    let cells = old_mid.len().saturating_mul(new_mid.len());
    if cells <= MAX_DIFF_LCS_CELLS {
        let old_len = old_mid.len();
        let new_len = new_mid.len();
        let cols = new_len.saturating_add(1);
        let dp_len = old_len.saturating_add(1).saturating_mul(cols);
        let mut table = vec![0u32; dp_len];

        for row in (0..old_len).rev() {
            for col in (0..new_len).rev() {
                let next_row = row.saturating_add(1);
                let next_col = col.saturating_add(1);
                let val = if old_mid.get(row) == new_mid.get(col) {
                    table
                        .get(next_row.saturating_mul(cols).saturating_add(next_col))
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(1)
                } else {
                    let down = table
                        .get(next_row.saturating_mul(cols).saturating_add(col))
                        .copied()
                        .unwrap_or(0);
                    let right = table
                        .get(row.saturating_mul(cols).saturating_add(next_col))
                        .copied()
                        .unwrap_or(0);
                    down.max(right)
                };
                if let Some(slot) = table.get_mut(row.saturating_mul(cols).saturating_add(col)) {
                    *slot = val;
                }
            }
        }

        let mut row: usize = 0;
        let mut col: usize = 0;
        while let (Some(&old_line), Some(&new_line)) = (old_mid.get(row), new_mid.get(col)) {
            if old_line == new_line {
                ops.push(DiffOp::Equal(old_line));
                row = row.saturating_add(1);
                col = col.saturating_add(1);
            } else {
                let down = table
                    .get(
                        row.saturating_add(1)
                            .saturating_mul(cols)
                            .saturating_add(col),
                    )
                    .copied()
                    .unwrap_or(0);
                let right = table
                    .get(
                        row.saturating_mul(cols)
                            .saturating_add(col.saturating_add(1)),
                    )
                    .copied()
                    .unwrap_or(0);
                if down >= right {
                    ops.push(DiffOp::Delete(old_line));
                    row = row.saturating_add(1);
                } else {
                    ops.push(DiffOp::Insert(new_line));
                    col = col.saturating_add(1);
                }
            }
        }
        for &line in old_mid.get(row..).unwrap_or_default() {
            ops.push(DiffOp::Delete(line));
        }
        for &line in new_mid.get(col..).unwrap_or_default() {
            ops.push(DiffOp::Insert(line));
        }
    } else {
        for &line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
        for &line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    }

    for &line in old
        .get(old.len().saturating_sub(suffix)..)
        .unwrap_or_default()
    {
        ops.push(DiffOp::Equal(line));
    }
    ops
}
