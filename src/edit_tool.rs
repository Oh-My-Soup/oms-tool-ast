//! Brokered structural code rewrite tool (`ast_edit`, [`oms_sdk::Tool`]).
//!
//! Supports `dry_run` preview unified diffs, metavariable substitution in replacement templates,
//! overlap conflict detection, and two-phase atomic multi-file commits with reverse-order
//! rollback on concurrent modification conflict or write failure (`R13`, `B3`, `CS-37`).

mod render;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, FsConstraints, MountMode,
    RelativeResourcePath, ResourceHandleId, SchedulingClass, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_platform_fs_safe::SafeDir;
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::json;

use self::render::{
    StagedFileSummary, SummaryPreviewBudget, push_fmt, render_edit_output, truncate_utf8,
};
use crate::{
    default_root_handle,
    error::AstError,
    glob_filter::GlobFilterSet,
    language::{Language, SUPPORTED_LANGUAGES_LIST},
    pattern::MAX_PATTERN_BYTES,
    resolve_root_handle,
    rewrite::{RewriteOptions, RewriteRule, rewrite_source, unified_diff},
    workspace::{
        BrokerTextRead, CommitError, ConfinedRootMode, DiscoveryRequest, FencingEpochs,
        MAX_AST_FILE_BYTES, RegisteredConfinedRoot, StagedFileWrite, authorize_fs_write,
        commit_staged_writes, discover_candidates, format_rollback_suffix,
        has_fs_write_scope_overlap, read_source_via_broker, resolve_scope_paths,
    },
};

/// Canonical OMS tool identifier for structural AST editing.
pub const AST_EDIT_TOOL_ID: &str = "ast_edit";

/// Default maximum files rewritten in one `ast_edit` call.
pub const DEFAULT_MAX_EDIT_FILES: u32 = 200;

/// Hard upper bound on files rewritten in one `ast_edit` call (`CS-37`).
pub const MAX_EDIT_FILES_CAP: u32 = 1_000;

/// Default maximum replacements across all files in one `ast_edit` call.
pub const DEFAULT_MAX_REPLACEMENTS: u32 = 1_000;

/// Hard upper bound on replacements across all files in one `ast_edit` call (`CS-37`).
pub const MAX_REPLACEMENTS_CAP: u32 = 5_000;

/// Hard upper bound on rewrite rules (`ops`) passed in a single `ast_edit` call (`CS-37`).
pub const MAX_REWRITE_OPS: usize = 64;

/// Maximum UTF-8 bytes emitted in rendered `ast_edit` diff summary and `details_json["files"]`
/// (`CS-37`).
pub const MAX_AST_EDIT_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum cumulative original + rewritten bytes staged in memory during Phase 1 (`CS-37`).
pub const MAX_STAGED_EDIT_BYTES: usize = 32 * 1024 * 1024;

/// Maximum UTF-8 bytes stored for each `before`/`after` snippet in `details_json["files"]`
/// (`CS-37`).
pub const MAX_EDIT_SNIPPET_BYTES: usize = 4_096;

/// Maximum warnings included in one `ast_edit` response (`CS-37`).
const MAX_REPORTED_WARNINGS: usize = 50;

/// Maximum UTF-8 bytes retained for a single warning string (`CS-37`).
const MAX_WARNING_BYTES: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AstEditOpInput {
    #[serde(alias = "pattern")]
    pat: String,
    #[serde(alias = "replacement")]
    out: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AstEditInput {
    #[serde(default)]
    root_handle: Option<String>,
    ops: Vec<AstEditOpInput>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    paths: Option<Vec<String>>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    exclude: Option<Vec<String>>,
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default, alias = "hidden")]
    include_hidden: Option<bool>,
    #[serde(default, alias = "gitignore")]
    respect_gitignore: Option<bool>,
    #[serde(default)]
    max_files: Option<u32>,
    #[serde(default)]
    max_replacements: Option<u32>,
    #[serde(default)]
    skip_overlaps: Option<bool>,
    #[serde(default)]
    fail_on_parse_error: Option<bool>,
}

/// Pure-Rust structural code rewrite tool (`ast_edit`) implementing [`oms_sdk::Tool`].
#[derive(Clone, Default)]
pub struct AstEditTool {
    confined_roots: BTreeMap<ResourceHandleId, RegisteredConfinedRoot>,
}

impl fmt::Debug for AstEditTool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let handles: Vec<&str> = self
            .confined_roots
            .keys()
            .map(ResourceHandleId::as_str)
            .collect();
        formatter
            .debug_struct("AstEditTool")
            .field("confined_roots", &handles)
            .finish()
    }
}

impl AstEditTool {
    /// Create a strictly brokered [`AstEditTool`] operating through [`oms_sdk::HostCapProxy`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a confined [`SafeDir`] for `root_handle` used as a discovery fallback when the
    /// active `HostCapProxy` does not implement `fs_glob`.
    ///
    /// All reads and atomic writes still flow strictly through [`oms_sdk::HostCapProxy`].
    pub fn with_confined_root(mut self, root_handle: ResourceHandleId, dir: Arc<SafeDir>) -> Self {
        self.confined_roots.insert(
            root_handle,
            RegisteredConfinedRoot {
                dir,
                mode: ConfinedRootMode::FallbackWhenUnsupported,
            },
        );
        self
    }

    /// Register a confined [`SafeDir`] for `root_handle` for direct `walk_confined` discovery
    /// after broker epoch/grant revalidation.
    ///
    /// All file reads and atomic writes still flow strictly through [`oms_sdk::HostCapProxy`].
    pub fn with_direct_confined_root(
        mut self,
        root_handle: ResourceHandleId,
        dir: Arc<SafeDir>,
    ) -> Self {
        self.confined_roots.insert(
            root_handle,
            RegisteredConfinedRoot {
                dir,
                mode: ConfinedRootMode::Direct,
            },
        );
        self
    }
}

fn edit_capabilities(
    root_handle: ResourceHandleId,
    subpath: Option<RelativeResourcePath>,
    dry_run: bool,
) -> Vec<CapabilitySpec> {
    let mut caps = vec![CapabilitySpec::FsRead {
        root_handle: root_handle.clone(),
        subpath: subpath.clone(),
        constraints: FsConstraints {
            max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    if !dry_run {
        caps.push(CapabilitySpec::FsWrite {
            root_handle,
            subpath,
            max_write_bytes: Some(MAX_AST_FILE_BYTES as u64),
        });
    }
    caps
}

#[async_trait]
impl Tool for AstEditTool {
    fn descriptor(&self) -> ToolDescriptor {
        let root_handle = default_root_handle();
        ToolDescriptor {
            tool_id: AST_EDIT_TOOL_ID.to_owned(),
            description: format!(
                "Perform pure-Rust structural AST-aware rewrites across workspace files using \
                 metavariable templates (`$VAR`, `$$$ARGS`). Supports `dry_run` preview unified \
                 diffs, overlap conflict detection, and two-phase atomic multi-file writes with \
                 rollback on conflict. Supported languages: {SUPPORTED_LANGUAGES_LIST}."
            ),
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "root_handle": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Opaque host-authorized workspace root handle (defaults to \"workspace\")."
                    },
                    "ops": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_REWRITE_OPS,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {
                                "pat": {
                                    "type": "string",
                                    "minLength": 1,
                                    "description": "Structural AST pattern to match."
                                },
                                "out": {
                                    "type": "string",
                                    "description": "Replacement template substituting captured metavariables (empty string deletes matched node)."
                                }
                            },
                            "required": ["pat", "out"]
                        },
                        "description": "Ordered rewrite rules (`pat` -> `out`)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional relative file or directory path beneath root_handle."
                    },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "description": "Optional list of relative file or directory paths beneath root_handle."
                    },
                    "lang": {
                        "type": "string",
                        "description": "Optional explicit language override (e.g. `cpp` for `.h` files)."
                    },
                    "glob": {
                        "type": "string",
                        "description": "Optional glob or `;`-separated globs / `!glob` exclusions."
                    },
                    "exclude": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional exclusion globs."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview unified diffs without modifying any files (defaults to false)."
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "description": "Include hidden dotfiles and dot-directories (defaults to false)."
                    },
                    "respect_gitignore": {
                        "type": "boolean",
                        "description": "Honor `.gitignore` files and skip `.git` directories (defaults to true)."
                    },
                    "max_files": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_EDIT_FILES_CAP,
                        "description": "Maximum files modified in one pass (defaults to 200, capped at 1000)."
                    },
                    "max_replacements": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_REPLACEMENTS_CAP,
                        "description": "Maximum total replacements across all files (defaults to 1000, capped at 5000)."
                    },
                    "skip_overlaps": {
                        "type": "boolean",
                        "description": "Skip overlapping matches instead of failing the rewrite (defaults to false)."
                    },
                    "fail_on_parse_error": {
                        "type": "boolean",
                        "description": "Abort entire batch if any candidate file has syntax errors (defaults to false)."
                    }
                },
                "required": ["ops"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: Some(ConflictFootprint {
                read_resources: vec![root_handle.clone()],
                write_resources: vec![root_handle.clone()],
                ..ConflictFootprint::default()
            }),
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: edit_capabilities(root_handle, None, false),
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: AstEditInput = serde_json::from_value(arguments.clone()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid ast_edit arguments: {err}"))
        })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let scopes = resolve_scope_paths(input.path.as_deref(), input.paths.as_deref())?;
        let subpath = if scopes.len() == 1 {
            scopes.first().filter(|path| !path.is_root()).cloned()
        } else {
            None
        };
        let dry_run = input.dry_run.unwrap_or(false);
        Ok(edit_capabilities(root_handle, subpath, dry_run))
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        let raw_handle = arguments
            .get("root_handle")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let root_handle = resolve_root_handle(raw_handle).ok()?;
        let dry_run = arguments
            .get("dry_run")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if dry_run {
            Some(ConflictFootprint {
                read_resources: vec![root_handle],
                ..ConflictFootprint::default()
            })
        } else {
            Some(ConflictFootprint {
                read_resources: vec![root_handle.clone()],
                write_resources: vec![root_handle],
                ..ConflictFootprint::default()
            })
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "ast_edit cancelled before execution".to_owned(),
            ));
        }

        let input: AstEditInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(format!("invalid ast_edit arguments: {err}"))
            })?;

        if input.ops.is_empty() {
            return Err(SdkError::InvalidArgument(
                "`ops` must include at least one rewrite rule".to_owned(),
            ));
        }
        if input.ops.len() > MAX_REWRITE_OPS {
            return Err(SdkError::InvalidArgument(format!(
                "too many rewrite ops ({} exceeds maximum of {MAX_REWRITE_OPS})",
                input.ops.len()
            )));
        }

        let mut seen_patterns: BTreeSet<String> = BTreeSet::new();
        let mut raw_ops: Vec<(String, String)> = Vec::with_capacity(input.ops.len());
        for (idx, op) in input.ops.into_iter().enumerate() {
            let trimmed_pat = op.pat.trim();
            if trimmed_pat.is_empty() {
                return Err(SdkError::InvalidArgument(format!(
                    "`ops[{idx}].pat` must be a non-empty AST pattern"
                )));
            }
            if trimmed_pat.len() > MAX_PATTERN_BYTES {
                return Err(SdkError::InvalidArgument(format!(
                    "`ops[{idx}].pat` length {} exceeds maximum of {MAX_PATTERN_BYTES} bytes",
                    trimmed_pat.len()
                )));
            }
            if op.out.len() > MAX_PATTERN_BYTES {
                return Err(SdkError::InvalidArgument(format!(
                    "`ops[{idx}].out` length {} exceeds maximum of {MAX_PATTERN_BYTES} bytes",
                    op.out.len()
                )));
            }
            if !seen_patterns.insert(trimmed_pat.to_owned()) {
                return Err(SdkError::InvalidArgument(format!(
                    "duplicate rewrite pattern `{trimmed_pat}` in `ops`"
                )));
            }
            raw_ops.push((trimmed_pat.to_owned(), op.out));
        }

        let root_handle = resolve_root_handle(input.root_handle)?;
        let scopes = resolve_scope_paths(input.path.as_deref(), input.paths.as_deref())?;
        let language_override = match input.lang.as_deref() {
            Some(raw_lang) => Some(
                Language::parse_alias(raw_lang)
                    .map_err(|err| SdkError::InvalidArgument(err.to_string()))?,
            ),
            None => None,
        };
        let filter_set = GlobFilterSet::parse(input.glob.as_deref(), input.exclude.as_deref())?;
        let dry_run = input.dry_run.unwrap_or(false);
        let include_hidden = input.include_hidden.unwrap_or(false);
        let respect_gitignore = input.respect_gitignore.unwrap_or(true);
        let skip_overlaps = input.skip_overlaps.unwrap_or(false);
        let fail_on_parse_error = input.fail_on_parse_error.unwrap_or(false);

        let max_files = match input.max_files {
            None => DEFAULT_MAX_EDIT_FILES as usize,
            Some(0) => {
                return Err(SdkError::InvalidArgument(
                    "ast_edit `max_files` must be >= 1".to_owned(),
                ));
            }
            Some(val) => val.min(MAX_EDIT_FILES_CAP) as usize,
        };
        let max_replacements = match input.max_replacements {
            None => DEFAULT_MAX_REPLACEMENTS as usize,
            Some(0) => {
                return Err(SdkError::InvalidArgument(
                    "ast_edit `max_replacements` must be >= 1".to_owned(),
                ));
            }
            Some(val) => val.min(MAX_REPLACEMENTS_CAP) as usize,
        };

        // Pre-compile rules: when `lang` is explicit, every op must compile for `lang`; when
        // `lang` is omitted, every op must compile for at least one supported language, and each
        // discovered file only runs the rules compatible with its language (preventing Rust
        // `#[test]` or C++ `#include` rules from aborting on `Cargo.toml` / `.py` files).
        let compiled_by_lang = compile_rules_table(&raw_ops, language_override)?;

        // Fail closed upfront when non-dry-run editing lacks any `FsWrite` capability covering a
        // requested scope (`R13`, `B3`, `CS-34`).
        if !dry_run && !invocation.granted_capabilities.is_empty() {
            for scope in &scopes {
                if !has_fs_write_scope_overlap(
                    &invocation.granted_capabilities,
                    &root_handle,
                    scope,
                ) {
                    return Err(SdkError::CapabilityDenied(format!(
                        "AST write access under `{}` on root `{root_handle}` denied by granted capabilities",
                        scope.as_str()
                    )));
                }
            }
        }

        let epochs = FencingEpochs::from_invocation(&invocation);
        ctx.progress
            .emit("staging structural AST rewrites in memory", None, None)
            .await?;

        let discovery = discover_candidates(
            &invocation,
            &ctx,
            &DiscoveryRequest {
                root_handle: &root_handle,
                scopes: &scopes,
                language_override,
                filter_set: &filter_set,
                include_hidden,
                respect_gitignore,
                require_write: !dry_run,
                epochs,
                confined_root: self.confined_roots.get(&root_handle),
            },
        )
        .await?;

        let mut warnings = discovery.warnings;
        let mut limit_reached = discovery.truncated;
        let mut files_searched: usize = 0;
        let mut total_replacements: usize = 0;
        let mut staged_total_bytes: usize = 0;
        let mut staged_writes: Vec<StagedFileWrite> = Vec::new();
        let mut summaries: Vec<StagedFileSummary> = Vec::new();
        let mut preview_budget = SummaryPreviewBudget::default();

        // Phase 1: Read and stage every file purely in memory before performing any write.
        for candidate in discovery.candidates {
            if ctx.cancel.is_cancelled() {
                return Err(SdkError::Cancelled(
                    "ast_edit cancelled during staging".to_owned(),
                ));
            }
            if staged_writes.len() >= max_files || total_replacements >= max_replacements {
                limit_reached = true;
                break;
            }

            let rules = match compiled_by_lang.get(&candidate.language) {
                Some(Ok(rules)) if !rules.is_empty() => rules,
                Some(Err(reason)) => {
                    if candidate.explicit_target && warnings.len() < MAX_REPORTED_WARNINGS {
                        warnings.push(format!(
                            "{}: rewrite ops are not compatible with {} ({reason})",
                            candidate.relative_path.as_str(),
                            candidate.language
                        ));
                    }
                    continue;
                }
                _ => continue,
            };

            let (text, raw_bytes) = match read_source_via_broker(
                &invocation.granted_capabilities,
                &ctx,
                &root_handle,
                &candidate.relative_path,
                epochs,
                candidate.explicit_target,
            )
            .await?
            {
                BrokerTextRead::Text { text, raw_bytes } => (text, raw_bytes),
                BrokerTextRead::Skipped(reason) => {
                    if candidate.explicit_target && warnings.len() < MAX_REPORTED_WARNINGS {
                        warnings.push(reason);
                    }
                    continue;
                }
            };

            files_searched = files_searched.saturating_add(1);
            let remaining_replacements = max_replacements.saturating_sub(total_replacements);
            let outcome = match rewrite_source(
                candidate.relative_path.as_str(),
                &text,
                candidate.language,
                rules,
                RewriteOptions {
                    max_replacements: remaining_replacements,
                    max_output_bytes: MAX_AST_FILE_BYTES,
                    skip_overlaps,
                    fail_on_parse_error,
                },
            ) {
                Ok(report) => report,
                Err(
                    err @ (AstError::OverlappingEdits { .. }
                    | AstError::ParseError { .. }
                    | AstError::LimitExceeded { .. }),
                ) => {
                    return Ok(edit_stage_error_output(
                        dry_run,
                        files_searched,
                        &err.to_string(),
                    ));
                }
                Err(err) => return Err(SdkError::InvalidArgument(err.to_string())),
            };

            if outcome.limit_reached {
                limit_reached = true;
            }
            for warn in outcome.warnings {
                if warnings.len() < MAX_REPORTED_WARNINGS {
                    warnings.push(warn);
                }
            }

            if outcome.replacements.is_empty() || outcome.rewritten == text {
                continue;
            }

            // Enforce per-file `FsWrite` capability and `max_write_bytes` before staging any write
            // (`R13`, `B3`, `CS-34`).
            if !dry_run
                && !invocation.granted_capabilities.is_empty()
                && !authorize_fs_write(
                    &invocation.granted_capabilities,
                    &root_handle,
                    &candidate.relative_path,
                    outcome.rewritten.len() as u64,
                )
            {
                return Err(SdkError::CapabilityDenied(format!(
                    "AST file write of {} bytes to `{}` under root `{root_handle}` denied by granted capabilities",
                    outcome.rewritten.len(),
                    candidate.relative_path.as_str()
                )));
            }

            // Enforce per-file write size cap (2 MiB, matching `oms-module.toml max_write_bytes`).
            if outcome.rewritten.len() > MAX_AST_FILE_BYTES {
                return Ok(edit_stage_error_output(
                    dry_run,
                    files_searched,
                    &format!(
                        "{}: rewritten file size {} exceeds maximum of {MAX_AST_FILE_BYTES} bytes",
                        candidate.relative_path.as_str(),
                        outcome.rewritten.len()
                    ),
                ));
            }

            // Enforce cumulative staged memory cap across files (`CS-37`).
            let file_staged_bytes = raw_bytes.len().saturating_add(outcome.rewritten.len());
            if staged_total_bytes
                .checked_add(file_staged_bytes)
                .is_none_or(|next| next > MAX_STAGED_EDIT_BYTES)
            {
                limit_reached = true;
                if warnings.len() < MAX_REPORTED_WARNINGS {
                    warnings.push(format!(
                        "staged edit memory budget ({MAX_STAGED_EDIT_BYTES} bytes) reached before `{}`; narrow `path` or reduce `max_files`",
                        candidate.relative_path.as_str()
                    ));
                }
                break;
            }
            staged_total_bytes = staged_total_bytes.saturating_add(file_staged_bytes);

            total_replacements = total_replacements.saturating_add(outcome.replacements.len());
            let summary = preview_budget.build_summary(
                candidate.relative_path.as_str().to_owned(),
                candidate.language,
                &outcome.replacements,
                || unified_diff(candidate.relative_path.as_str(), &text, &outcome.rewritten),
            );
            staged_writes.push(StagedFileWrite {
                path: candidate.relative_path.clone(),
                original_bytes: raw_bytes,
                new_bytes: outcome.rewritten.into_bytes(),
            });
            summaries.push(summary);
        }

        let bounded_warnings: Vec<String> = warnings
            .iter()
            .take(MAX_REPORTED_WARNINGS)
            .map(|warn| truncate_utf8(warn, MAX_WARNING_BYTES))
            .collect();

        if staged_writes.is_empty() {
            let mut msg = "No replacements made.".to_owned();
            if !bounded_warnings.is_empty() {
                msg.push_str("\nWarnings:\n");
                for warn in &bounded_warnings {
                    push_fmt(&mut msg, format_args!("  - {warn}\n"));
                }
            }
            return Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text: msg }],
                details_json: json!({
                    "applied": false,
                    "dry_run": dry_run,
                    "files_touched": 0,
                    "total_replacements": 0,
                    "files_searched": files_searched,
                    "limit_reached": limit_reached,
                    "output_truncated": false,
                    "warnings": bounded_warnings,
                    "files": [],
                }),
                is_error: false,
                artifacts: Vec::new(),
            });
        }

        // Phase 2: Commit atomically with conflict detection and reverse-order rollback unless
        // `dry_run` is enabled.
        if !dry_run {
            if let Err(commit_err) = commit_staged_writes(
                &invocation.granted_capabilities,
                &ctx,
                &root_handle,
                epochs,
                &staged_writes,
            )
            .await
            {
                match commit_err {
                    CommitError::Security(sdk_err) => return Err(sdk_err),
                    CommitError::Conflict {
                        path,
                        rolled_back,
                        rollback_errors,
                    } => {
                        let suffix = format_rollback_suffix(rolled_back, &rollback_errors);
                        let msg = format!(
                            "Conflict: `{path}` changed on disk while ast_edit was committing{suffix}."
                        );
                        return Ok(ToolOutput {
                            content_blocks: vec![ContentBlock::Text { text: msg.clone() }],
                            details_json: json!({
                                "applied": false,
                                "dry_run": false,
                                "conflict": true,
                                "conflict_path": path,
                                "rolled_back_files": rolled_back,
                                "rollback_errors": rollback_errors,
                                "error": msg,
                            }),
                            is_error: true,
                            artifacts: Vec::new(),
                        });
                    }
                    CommitError::WriteFailure {
                        path,
                        reason,
                        rolled_back,
                        rollback_errors,
                    } => {
                        let suffix = format_rollback_suffix(rolled_back, &rollback_errors);
                        let msg = format!("Failed writing `{path}`: {reason}{suffix}.");
                        return Ok(ToolOutput {
                            content_blocks: vec![ContentBlock::Text { text: msg.clone() }],
                            details_json: json!({
                                "applied": false,
                                "dry_run": false,
                                "conflict": false,
                                "failed_path": path,
                                "rolled_back_files": rolled_back,
                                "rollback_errors": rollback_errors,
                                "error": msg,
                            }),
                            is_error: true,
                            artifacts: Vec::new(),
                        });
                    }
                }
            }
        }

        let applied = !dry_run;
        // Post-commit progress notifications are best-effort so a closed progress sink never
        // turns an already-committed edit into an error.
        let progress_msg = if applied {
            format!(
                "applied {total_replacements} replacement(s) across {} file(s)",
                summaries.len()
            )
        } else {
            format!(
                "previewed {total_replacements} replacement(s) across {} file(s) (dry_run)",
                summaries.len()
            )
        };
        let progress_warning = ctx
            .progress
            .emit(
                progress_msg,
                Some(summaries.len() as u64),
                Some(summaries.len() as u64),
            )
            .await
            .err()
            .map(|err| err.to_string());

        let (rendered_text, files_json, output_truncated) = render_edit_output(
            &summaries,
            applied,
            total_replacements,
            limit_reached,
            &bounded_warnings,
        );

        let mut details_json = json!({
            "applied": applied,
            "dry_run": dry_run,
            "files_touched": summaries.len(),
            "total_replacements": total_replacements,
            "files_searched": files_searched,
            "limit_reached": limit_reached,
            "output_truncated": output_truncated,
            "warnings": bounded_warnings,
            "files": files_json,
        });
        if let (Some(warn), Some(map)) = (progress_warning, details_json.as_object_mut()) {
            map.insert("progress_warning".to_owned(), json!(warn));
        }

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: rendered_text,
            }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

fn edit_stage_error_output(dry_run: bool, files_searched: usize, error_msg: &str) -> ToolOutput {
    ToolOutput {
        content_blocks: vec![ContentBlock::Text {
            text: error_msg.to_owned(),
        }],
        details_json: json!({
            "applied": false,
            "dry_run": dry_run,
            "error": error_msg,
            "files_touched": 0,
            "total_replacements": 0,
            "files_searched": files_searched,
        }),
        is_error: true,
        artifacts: Vec::new(),
    }
}

fn compile_rules_table(
    raw_ops: &[(String, String)],
    language_override: Option<Language>,
) -> Result<BTreeMap<Language, Result<Vec<RewriteRule>, String>>, SdkError> {
    let mut table = BTreeMap::new();
    if let Some(lang) = language_override {
        let mut rules = Vec::with_capacity(raw_ops.len());
        for (pat, out) in raw_ops {
            rules.push(
                RewriteRule::compile(pat, out, lang)
                    .map_err(|err| SdkError::InvalidArgument(err.to_string()))?,
            );
        }
        table.insert(lang, Ok(rules));
        return Ok(table);
    }

    let mut per_lang: BTreeMap<Language, Vec<RewriteRule>> = BTreeMap::new();
    let mut first_lang_err: BTreeMap<Language, String> = BTreeMap::new();

    for (pat, out) in raw_ops {
        let mut op_valid_somewhere = false;
        let mut preferred_err: Option<AstError> = None;

        for &lang in Language::ALL {
            match RewriteRule::compile(pat, out, lang) {
                Ok(rule) => {
                    op_valid_somewhere = true;
                    per_lang.entry(lang).or_default().push(rule);
                }
                Err(err) => {
                    first_lang_err
                        .entry(lang)
                        .or_insert_with(|| err.to_string());
                    let replace_pref = matches!(
                        (&preferred_err, &err),
                        (None, _)
                            | (
                                Some(AstError::InvalidPattern { .. }),
                                AstError::InvalidTemplate { .. },
                            )
                    );
                    if replace_pref {
                        preferred_err = Some(err);
                    }
                }
            }
        }

        if !op_valid_somewhere {
            return Err(SdkError::InvalidArgument(preferred_err.map_or_else(
                || "invalid rewrite op".to_owned(),
                |err| err.to_string(),
            )));
        }
    }

    for &lang in Language::ALL {
        if let Some(rules) = per_lang.remove(&lang) {
            table.insert(lang, Ok(rules));
        } else if let Some(reason) = first_lang_err.remove(&lang) {
            table.insert(lang, Err(reason));
        }
    }
    Ok(table)
}
