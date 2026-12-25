//! Bounded summary construction and text/JSON output rendering for [`super::AstEditTool`]
//! (`CS-37`).

use std::fmt::{self, Write as _};

use serde_json::json;

use super::{MAX_AST_EDIT_OUTPUT_BYTES, MAX_EDIT_SNIPPET_BYTES};
use crate::{language::Language, line_index::SourceSpan, rewrite::Replacement};

/// Truncation marker appended when diff preview hits [`MAX_AST_EDIT_OUTPUT_BYTES`].
const DIFF_TRUNCATED_BANNER: &str = "\n[Diff preview truncated at output byte cap]\n";

/// Maximum UTF-8 bytes retained for a single warning string (`CS-37`).
const MAX_WARNING_BYTES: usize = 512;

/// Bounded preview of a single replacement retained for `details_json["files"][i]["changes"]`.
pub(super) struct ReplacementPreview {
    pub(super) span: SourceSpan,
    pub(super) before: String,
    pub(super) after: String,
}

/// Bounded per-file summary retained during Phase 1 staging.
pub(super) struct StagedFileSummary {
    pub(super) path: String,
    pub(super) language: Language,
    pub(super) replacement_count: usize,
    pub(super) changes: Vec<ReplacementPreview>,
    pub(super) changes_truncated: bool,
    pub(super) diff: String,
    pub(super) diff_truncated: bool,
}

/// Mutable byte budgets tracked while building [`StagedFileSummary`] instances in Phase 1 so
/// preview metadata never grows unbounded across up to 1,000 files (`CS-37`).
#[derive(Default)]
pub(super) struct SummaryPreviewBudget {
    diff_bytes: usize,
    changes_bytes: usize,
}

impl SummaryPreviewBudget {
    pub(super) fn build_summary(
        &mut self,
        path: String,
        language: Language,
        replacements: &[Replacement],
        compute_diff: impl FnOnce() -> String,
    ) -> StagedFileSummary {
        let replacement_count = replacements.len();

        let (diff, diff_truncated) = if self.diff_bytes >= MAX_AST_EDIT_OUTPUT_BYTES {
            (String::new(), true)
        } else {
            let full_diff = compute_diff();
            let remaining = MAX_AST_EDIT_OUTPUT_BYTES.saturating_sub(self.diff_bytes);
            if full_diff.len() <= remaining {
                self.diff_bytes = self.diff_bytes.saturating_add(full_diff.len());
                (full_diff, false)
            } else {
                let capped = truncate_utf8_plain(&full_diff, remaining);
                self.diff_bytes = MAX_AST_EDIT_OUTPUT_BYTES;
                (capped, true)
            }
        };

        let mut changes = Vec::new();
        let mut changes_truncated = false;
        for rep in replacements {
            if self.changes_bytes >= MAX_AST_EDIT_OUTPUT_BYTES {
                changes_truncated = true;
                break;
            }
            let before = truncate_utf8(&rep.before, MAX_EDIT_SNIPPET_BYTES);
            let after = truncate_utf8(&rep.after, MAX_EDIT_SNIPPET_BYTES);
            let entry_bytes = before.len().saturating_add(after.len()).saturating_add(96);
            if self.changes_bytes.saturating_add(entry_bytes) > MAX_AST_EDIT_OUTPUT_BYTES {
                changes_truncated = true;
                break;
            }
            self.changes_bytes = self.changes_bytes.saturating_add(entry_bytes);
            changes.push(ReplacementPreview {
                span: rep.span,
                before,
                after,
            });
        }

        StagedFileSummary {
            path,
            language,
            replacement_count,
            changes,
            changes_truncated,
            diff,
            diff_truncated,
        }
    }
}

/// Render bounded text diff preview and bounded `details_json["files"]` array, enforcing
/// [`MAX_AST_EDIT_OUTPUT_BYTES`] on BOTH channels (`CS-37`).
pub(super) fn render_edit_output(
    summaries: &[StagedFileSummary],
    applied: bool,
    total_replacements: usize,
    limit_reached: bool,
    warnings: &[String],
) -> (String, Vec<serde_json::Value>, bool) {
    let mut out = String::new();
    let header = if applied {
        format!(
            "Applied {total_replacements} replacement(s) across {} file(s).\n",
            summaries.len()
        )
    } else {
        format!(
            "Dry-run preview: {total_replacements} replacement(s) across {} file(s) (no files written).\n",
            summaries.len()
        )
    };
    out.push_str(&header);

    let mut tail = String::new();
    if limit_reached {
        tail.push_str(
            "\nLimit reached; narrow `path` or increase `max_files`/`max_replacements`.\n",
        );
    }
    if !warnings.is_empty() {
        tail.push_str("\nWarnings:\n");
        for warn in warnings {
            let short = truncate_utf8(warn, MAX_WARNING_BYTES);
            push_fmt(&mut tail, format_args!("  - {short}\n"));
        }
    }

    let mut text_capped = false;
    let mut wrote_any_diff = false;
    let diff_text_limit = MAX_AST_EDIT_OUTPUT_BYTES
        .saturating_sub(DIFF_TRUNCATED_BANNER.len())
        .saturating_sub(tail.len());

    for summary in summaries {
        if text_capped {
            break;
        }
        if summary.diff.is_empty() && summary.diff_truncated {
            text_capped = true;
            out.push_str(DIFF_TRUNCATED_BANNER);
            break;
        }
        let addition_len = summary.diff.len().saturating_add(1);
        if out.len().saturating_add(addition_len) <= diff_text_limit {
            out.push('\n');
            out.push_str(&summary.diff);
            wrote_any_diff = true;
            if summary.diff_truncated {
                text_capped = true;
                out.push_str(DIFF_TRUNCATED_BANNER);
                break;
            }
        } else {
            if !wrote_any_diff && out.len().saturating_add(1) < diff_text_limit {
                let remaining = diff_text_limit.saturating_sub(out.len().saturating_add(1));
                let prefix = truncate_utf8_plain(&summary.diff, remaining);
                if !prefix.is_empty() {
                    out.push('\n');
                    out.push_str(&prefix);
                }
            }
            text_capped = true;
            out.push_str(DIFF_TRUNCATED_BANNER);
            break;
        }
    }

    out.push_str(&tail);

    let (files_json, json_capped) = render_files_json_bounded(summaries);
    (out, files_json, text_capped || json_capped)
}

fn render_files_json_bounded(summaries: &[StagedFileSummary]) -> (Vec<serde_json::Value>, bool) {
    let mut files_json = Vec::new();
    // Reserve 2 bytes for the enclosing JSON array brackets `[]`.
    let mut rendered_json_bytes: usize = 2;
    let mut json_capped = false;

    for summary in summaries {
        let sep_bytes = usize::from(!files_json.is_empty());
        let skeleton = build_file_json(
            &summary.path,
            summary.language,
            summary.replacement_count,
            "",
            &[],
            true,
            true,
        );
        let skeleton_bytes = json_serialized_len(&skeleton);
        if rendered_json_bytes
            .saturating_add(sep_bytes)
            .saturating_add(skeleton_bytes)
            > MAX_AST_EDIT_OUTPUT_BYTES
        {
            json_capped = true;
            break;
        }

        let remaining_after_skeleton = MAX_AST_EDIT_OUTPUT_BYTES.saturating_sub(
            rendered_json_bytes
                .saturating_add(sep_bytes)
                .saturating_add(skeleton_bytes),
        );

        // Fit bounded change previews first within remaining JSON byte budget.
        let mut changes_json = Vec::new();
        let mut changes_bytes_used: usize = 0;
        let mut changes_truncated = summary.changes_truncated;
        for rep in &summary.changes {
            let change_obj = json!({
                "start_line": rep.span.start.line,
                "start_col": rep.span.start.col,
                "end_line": rep.span.end.line,
                "end_col": rep.span.end.col,
                "byte_start": rep.span.bytes.start,
                "byte_end": rep.span.bytes.end,
                "before": rep.before,
                "after": rep.after,
            });
            let change_len = json_serialized_len(&change_obj).saturating_add(1);
            if changes_bytes_used.saturating_add(change_len) > remaining_after_skeleton {
                changes_truncated = true;
                break;
            }
            changes_bytes_used = changes_bytes_used.saturating_add(change_len);
            changes_json.push(change_obj);
        }

        // Fit bounded diff string into the remaining JSON byte budget (accounting for JSON escaping).
        let remaining_for_diff = remaining_after_skeleton.saturating_sub(changes_bytes_used);
        let (diff_str, diff_truncated) =
            fit_json_string_budget(&summary.diff, summary.diff_truncated, remaining_for_diff);

        if changes_truncated || diff_truncated {
            json_capped = true;
        }

        let file_obj = build_file_json(
            &summary.path,
            summary.language,
            summary.replacement_count,
            &diff_str,
            &changes_json,
            diff_truncated,
            changes_truncated,
        );
        let obj_bytes = json_serialized_len(&file_obj);
        if rendered_json_bytes
            .saturating_add(sep_bytes)
            .saturating_add(obj_bytes)
            <= MAX_AST_EDIT_OUTPUT_BYTES
        {
            rendered_json_bytes = rendered_json_bytes
                .saturating_add(sep_bytes)
                .saturating_add(obj_bytes);
            files_json.push(file_obj);
        } else {
            // Fall back to the minimal entry (which already verified fit above).
            json_capped = true;
            files_json.push(skeleton);
            break;
        }
    }

    (files_json, json_capped)
}

fn build_file_json(
    path: &str,
    language: Language,
    replacement_count: usize,
    diff: &str,
    changes: &[serde_json::Value],
    diff_truncated: bool,
    changes_truncated: bool,
) -> serde_json::Value {
    let mut obj = json!({
        "path": path,
        "language": language.canonical_name(),
        "replacement_count": replacement_count,
        "diff": diff,
        "changes": changes,
    });
    if let Some(map) = obj.as_object_mut() {
        if diff_truncated {
            map.insert("diff_truncated".to_owned(), json!(true));
        }
        if changes_truncated {
            map.insert("changes_truncated".to_owned(), json!(true));
        }
    }
    obj
}

fn fit_json_string_budget(
    text: &str,
    already_truncated: bool,
    max_json_bytes: usize,
) -> (String, bool) {
    if text.is_empty() {
        return (String::new(), already_truncated);
    }
    let full_encoded_len = json_str_encoded_payload_len(text);
    if full_encoded_len <= max_json_bytes {
        return (text.to_owned(), already_truncated);
    }
    if max_json_bytes == 0 {
        return (String::new(), true);
    }
    // Binary search largest valid UTF-8 prefix whose JSON-escaped payload fits in `max_json_bytes`.
    let mut low: usize = 0;
    let mut high: usize = text.len().min(max_json_bytes);
    while low < high {
        let mid = low.saturating_add(high.saturating_sub(low).saturating_add(1) / 2);
        let mut boundary = mid;
        while boundary > low && !text.is_char_boundary(boundary) {
            boundary = boundary.saturating_sub(1);
        }
        if boundary == low {
            break;
        }
        let prefix = text.get(..boundary).unwrap_or_default();
        if json_str_encoded_payload_len(prefix) <= max_json_bytes {
            low = boundary;
        } else {
            high = boundary.saturating_sub(1);
        }
    }
    (text.get(..low).unwrap_or_default().to_owned(), true)
}

fn json_str_encoded_payload_len(text: &str) -> usize {
    // Subtract 2 bytes for surrounding quotes because skeleton already accounted for `""`.
    serde_json::to_string(text).map_or(usize::MAX, |encoded| encoded.len().saturating_sub(2))
}

fn json_serialized_len(value: &serde_json::Value) -> usize {
    serde_json::to_string(value).map_or(usize::MAX, |encoded| encoded.len())
}

pub(super) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = text.get(..end).unwrap_or_default();
    format!("{prefix}…")
}

fn truncate_utf8_plain(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}

pub(super) fn push_fmt(out: &mut String, args: fmt::Arguments<'_>) {
    if out.write_fmt(args).is_err() {
        // Formatting into an in-memory `String` is infallible.
    }
}
