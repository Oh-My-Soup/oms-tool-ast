//! Brokered structural code search tool (`ast_grep`, [`oms_sdk::Tool`]).
//!
//! Mediates all workspace reads through [`oms_sdk::HostCapProxy`] (with optional confined
//! [`oms_platform_fs_safe::SafeDir`] traversal via `walk_confined` and `follow_symlinks: false`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write as _},
    sync::Arc,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, FsConstraints, MountMode,
    ResourceHandleId, SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput,
};
use oms_platform_fs_safe::SafeDir;
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::json;

use crate::{
    default_root_handle,
    error::AstError,
    glob_filter::GlobFilterSet,
    language::{Language, SUPPORTED_LANGUAGES_LIST},
    matcher::{
        AstMatch, MAX_MATERIALIZED_MATCH_BYTES, MatchMaterialization,
        find_in_source_with_materialization, truncate_utf8_with_ellipsis,
    },
    pattern::{CompiledPattern, MAX_PATTERN_BYTES},
    resolve_root_handle,
    workspace::{
        BrokerTextRead, ConfinedRootMode, DiscoveryRequest, FencingEpochs, MAX_AST_FILE_BYTES,
        RegisteredConfinedRoot, discover_candidates, read_source_via_broker, resolve_scope_paths,
    },
};

/// Canonical OMS tool identifier for structural AST search.
pub const AST_GREP_TOOL_ID: &str = "ast_grep";

/// Default maximum matches returned per `ast_grep` page when `limit` is omitted.
pub const DEFAULT_AST_GREP_LIMIT: u32 = 50;

/// Hard upper bound on matches returned in a single `ast_grep` page (`CS-37`).
pub const MAX_AST_GREP_LIMIT: u32 = 500;

/// Default maximum matches retained per file (`CS-37`).
pub const DEFAULT_PER_FILE_MATCH_CAP: u32 = 50;

/// Hard upper bound on matches retained per file (`CS-37`).
pub const MAX_PER_FILE_MATCH_CAP: u32 = 200;

/// Maximum matches collected across all files before pagination (`CS-37`).
const MAX_COLLECTED_MATCHES: usize = 2_000;

/// Maximum UTF-8 bytes stored for any single rendered match text snippet or capture (`CS-37`).
pub const MAX_MATCH_TEXT_BYTES: usize = 4_096;

/// Maximum cumulative UTF-8 bytes rendered across all captures of a single match (`CS-37`).
const MAX_MATCH_CAPTURES_TOTAL_BYTES: usize = 16 * 1024;

/// Maximum UTF-8 bytes emitted in rendered `ast_grep` text output and mirrored `details_json`
/// match payload (`CS-37`).
pub const MAX_AST_GREP_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum parse/traversal warnings included in a single `ast_grep` response (`CS-37`).
const MAX_REPORTED_WARNINGS: usize = 50;

/// Maximum UTF-8 bytes retained for any single warning line (`CS-37`).
const MAX_WARNING_BYTES: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AstGrepInput {
    #[serde(default)]
    root_handle: Option<String>,
    #[serde(alias = "pattern")]
    pat: String,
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
    #[serde(default, alias = "hidden")]
    include_hidden: Option<bool>,
    #[serde(default, alias = "gitignore")]
    respect_gitignore: Option<bool>,
    #[serde(default, alias = "offset")]
    skip: Option<u32>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    max_matches_per_file: Option<u32>,
}

struct FileHit {
    path: String,
    language: Language,
    matched: AstMatch,
}

/// Pure-Rust structural code search tool (`ast_grep`) implementing [`oms_sdk::Tool`].
#[derive(Clone, Default)]
pub struct AstGrepTool {
    confined_roots: BTreeMap<ResourceHandleId, RegisteredConfinedRoot>,
}

impl fmt::Debug for AstGrepTool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let handles: Vec<&str> = self
            .confined_roots
            .keys()
            .map(ResourceHandleId::as_str)
            .collect();
        formatter
            .debug_struct("AstGrepTool")
            .field("confined_roots", &handles)
            .finish()
    }
}

impl AstGrepTool {
    /// Create a strictly brokered [`AstGrepTool`] operating through [`oms_sdk::HostCapProxy`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a confined [`SafeDir`] for `root_handle` used as a fallback when the active
    /// `HostCapProxy` does not implement `fs_glob`.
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

    /// Register a confined [`SafeDir`] for `root_handle` to traverse directly via
    /// [`oms_platform_fs_safe::walk_confined`] after revalidating fencing epochs and directory
    /// grants through [`oms_sdk::HostCapProxy`].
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

#[async_trait]
impl Tool for AstGrepTool {
    fn descriptor(&self) -> ToolDescriptor {
        let root_handle = default_root_handle();
        ToolDescriptor {
            tool_id: AST_GREP_TOOL_ID.to_owned(),
            description: format!(
                "Search workspace code using pure-Rust structural AST patterns with metavariables \
                 (`$NAME` single node, `$_` single wildcard, `$$$NAME` zero-or-more nodes, `$$$` \
                 variadic wildcard; repeated metavariables enforce structural identity). \
                 Ignores comments and string literal interiors and respects balanced `()`, `[]`, `{{}}`. \
                 Supported languages: {SUPPORTED_LANGUAGES_LIST}."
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
                    "pat": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Structural AST pattern with optional metavariables (`$VAR`, `$_`, `$$$ARGS`, `$$$`)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional relative file or directory path beneath root_handle (defaults to root)."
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
                    "include_hidden": {
                        "type": "boolean",
                        "description": "Search hidden dotfiles and dot-directories (defaults to false)."
                    },
                    "respect_gitignore": {
                        "type": "boolean",
                        "description": "Honor `.gitignore` files and skip `.git` directories (defaults to true)."
                    },
                    "skip": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Zero-based match offset for pagination (defaults to 0)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_AST_GREP_LIMIT,
                        "description": "Maximum matches returned in this page (defaults to 50, capped at 500)."
                    },
                    "max_matches_per_file": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_PER_FILE_MATCH_CAP,
                        "description": "Maximum matches retained per file (defaults to 50, capped at 200)."
                    }
                },
                "required": ["pat"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: Some(ConflictFootprint {
                read_resources: vec![root_handle.clone()],
                ..ConflictFootprint::default()
            }),
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::FsRead {
                root_handle,
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            }],
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: AstGrepInput = serde_json::from_value(arguments.clone()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid ast_grep arguments: {err}"))
        })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let scopes = resolve_scope_paths(input.path.as_deref(), input.paths.as_deref())?;
        let subpath = if scopes.len() == 1 {
            scopes.first().filter(|path| !path.is_root()).cloned()
        } else {
            None
        };
        Ok(vec![CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints: FsConstraints {
                max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        }])
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        let raw_handle = arguments
            .get("root_handle")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let root_handle = resolve_root_handle(raw_handle).ok()?;
        Some(ConflictFootprint {
            read_resources: vec![root_handle],
            ..ConflictFootprint::default()
        })
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "ast_grep cancelled before execution".to_owned(),
            ));
        }

        let input: AstGrepInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(format!("invalid ast_grep arguments: {err}"))
            })?;

        let raw_pattern = input.pat.trim();
        if raw_pattern.is_empty() {
            return Err(SdkError::InvalidArgument(
                "`pat` must be a non-empty AST pattern".to_owned(),
            ));
        }
        if raw_pattern.len() > MAX_PATTERN_BYTES {
            return Err(SdkError::InvalidArgument(format!(
                "pattern length {} exceeds maximum of {MAX_PATTERN_BYTES} bytes",
                raw_pattern.len()
            )));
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
        let include_hidden = input.include_hidden.unwrap_or(false);
        let respect_gitignore = input.respect_gitignore.unwrap_or(true);
        let skip = input.skip.unwrap_or(0) as usize;
        let limit = match input.limit {
            None => DEFAULT_AST_GREP_LIMIT as usize,
            Some(0) => {
                return Err(SdkError::InvalidArgument(
                    "ast_grep `limit` must be >= 1".to_owned(),
                ));
            }
            Some(val) => val.min(MAX_AST_GREP_LIMIT) as usize,
        };
        let per_file_cap = match input.max_matches_per_file {
            None => DEFAULT_PER_FILE_MATCH_CAP as usize,
            Some(0) => {
                return Err(SdkError::InvalidArgument(
                    "ast_grep `max_matches_per_file` must be >= 1".to_owned(),
                ));
            }
            Some(val) => val.min(MAX_PER_FILE_MATCH_CAP) as usize,
        };

        // Pre-compile immediately: when `lang` is explicit, fail fast on that exact language;
        // when `lang` is omitted, compile across all supported languages so patterns valid in at
        // least one language (e.g. Rust `#[test]` or C++ `#include <$H>`) cleanly skip incompatible
        // languages like TOML/Python instead of aborting the workspace search.
        let compiled_by_lang = compile_pattern_table(raw_pattern, language_override)?;

        let epochs = FencingEpochs::from_invocation(&invocation);

        ctx.progress
            .emit("discovering workspace files for ast_grep", None, None)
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
                require_write: false,
                epochs,
                confined_root: self.confined_roots.get(&root_handle),
            },
        )
        .await?;

        let page_end_target = skip.saturating_add(limit);
        let mut warnings = discovery.warnings;
        let mut page_hits: Vec<FileHit> = Vec::new();
        let mut page_hits_bytes: usize = 0;
        let mut total_matches: usize = 0;
        let mut files_searched: usize = 0;
        let mut matched_files: BTreeSet<String> = BTreeSet::new();
        let mut backend_truncated = discovery.truncated;

        for candidate in discovery.candidates {
            if ctx.cancel.is_cancelled() {
                return Err(SdkError::Cancelled(
                    "ast_grep cancelled during search".to_owned(),
                ));
            }
            if total_matches >= MAX_COLLECTED_MATCHES {
                backend_truncated = true;
                break;
            }

            let pattern = match compiled_by_lang.get(&candidate.language) {
                Some(Ok(compiled)) => compiled,
                Some(Err(reason)) => {
                    if candidate.explicit_target && warnings.len() < MAX_REPORTED_WARNINGS {
                        warnings.push(format!(
                            "{}: pattern is not compatible with {} ({reason})",
                            candidate.relative_path.as_str(),
                            candidate.language
                        ));
                    }
                    continue;
                }
                None => continue,
            };

            let text = match read_source_via_broker(
                &invocation.granted_capabilities,
                &ctx,
                &root_handle,
                &candidate.relative_path,
                epochs,
                candidate.explicit_target,
            )
            .await?
            {
                BrokerTextRead::Text { text, .. } => text,
                BrokerTextRead::Skipped(reason) => {
                    if candidate.explicit_target && warnings.len() < MAX_REPORTED_WARNINGS {
                        warnings.push(reason);
                    }
                    continue;
                }
            };

            files_searched = files_searched.saturating_add(1);
            let remaining_budget = MAX_COLLECTED_MATCHES.saturating_sub(total_matches);
            let file_budget = per_file_cap.min(remaining_budget);

            let report = match find_in_source_with_materialization(
                &text,
                candidate.language,
                pattern,
                file_budget,
                MatchMaterialization::Truncated {
                    max_text_bytes: MAX_MATCH_TEXT_BYTES,
                    max_captures_total_bytes: MAX_MATCH_CAPTURES_TOTAL_BYTES,
                    max_total_bytes: MAX_MATERIALIZED_MATCH_BYTES,
                },
            ) {
                Ok(report) => report,
                Err(AstError::LimitExceeded { reason }) => {
                    backend_truncated = true;
                    if warnings.len() < MAX_REPORTED_WARNINGS {
                        warnings.push(format!("{}: {reason}", candidate.relative_path.as_str()));
                    }
                    continue;
                }
                Err(err) => return Err(SdkError::InvalidArgument(err.to_string())),
            };

            if report.limit_reached {
                backend_truncated = true;
            }
            for warn in report.warnings {
                if warnings.len() < MAX_REPORTED_WARNINGS {
                    warnings.push(format!("{}: {warn}", candidate.relative_path.as_str()));
                }
            }

            if !report.matches.is_empty() {
                matched_files.insert(candidate.relative_path.as_str().to_owned());
            }
            for matched in report.matches {
                let match_idx = total_matches;
                total_matches = total_matches.saturating_add(1);
                if match_idx >= skip
                    && match_idx < page_end_target
                    && page_hits_bytes <= MAX_AST_GREP_OUTPUT_BYTES
                {
                    let captures_bytes: usize = matched
                        .captures
                        .iter()
                        .map(|(name, val)| name.as_str().len().saturating_add(val.len()))
                        .sum();
                    let payload_bytes = candidate
                        .relative_path
                        .as_str()
                        .len()
                        .saturating_add(matched.text.len())
                        .saturating_add(captures_bytes);
                    page_hits_bytes = page_hits_bytes.saturating_add(payload_bytes);
                    page_hits.push(FileHit {
                        path: candidate.relative_path.as_str().to_owned(),
                        language: candidate.language,
                        matched,
                    });
                }
            }
        }

        let page_end = page_end_target.min(total_matches);
        let has_more = page_end < total_matches || backend_truncated;

        ctx.progress
            .emit(
                format!(
                    "matched {} hit(s) across {} file(s)",
                    page_hits.len(),
                    matched_files.len()
                ),
                Some(page_hits.len() as u64),
                None,
            )
            .await?;

        let bounded_warnings: Vec<String> = warnings
            .iter()
            .take(MAX_REPORTED_WARNINGS)
            .map(|warn| truncate_utf8_with_ellipsis(warn, MAX_WARNING_BYTES))
            .collect();
        let (rendered_text, matches_json, output_capped) =
            render_grep_output(&page_hits, skip, has_more, &bounded_warnings, total_matches);
        let limit_reached = has_more || output_capped;

        let mut details_json = json!({
            "pattern": raw_pattern,
            "match_count": matches_json.len(),
            "total_matches": total_matches,
            "file_count": matched_files.len(),
            "files_searched": files_searched,
            "skip": skip,
            "limit": limit,
            "limit_reached": limit_reached,
            "output_truncated": output_capped,
            "warnings": bounded_warnings,
            "matches": matches_json,
        });
        if limit_reached {
            let next_skip = skip.saturating_add(matches_json.len());
            if let Some(map) = details_json.as_object_mut() {
                map.insert("next_skip".to_owned(), json!(next_skip));
            }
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

fn compile_pattern_table(
    raw_pattern: &str,
    language_override: Option<Language>,
) -> Result<BTreeMap<Language, Result<CompiledPattern, String>>, SdkError> {
    let mut table = BTreeMap::new();
    if let Some(lang) = language_override {
        let compiled = CompiledPattern::compile(raw_pattern, lang)
            .map_err(|err| SdkError::InvalidArgument(err.to_string()))?;
        table.insert(lang, Ok(compiled));
        return Ok(table);
    }

    let mut any_ok = false;
    let mut first_error: Option<String> = None;
    for &lang in Language::ALL {
        match CompiledPattern::compile(raw_pattern, lang) {
            Ok(compiled) => {
                any_ok = true;
                table.insert(lang, Ok(compiled));
            }
            Err(err) => {
                let msg = err.to_string();
                if first_error.is_none() {
                    first_error = Some(msg.clone());
                }
                table.insert(lang, Err(msg));
            }
        }
    }

    if !any_ok {
        return Err(SdkError::InvalidArgument(
            first_error.unwrap_or_else(|| "invalid AST pattern".to_owned()),
        ));
    }
    Ok(table)
}

fn render_grep_output(
    hits: &[FileHit],
    skip: usize,
    has_more: bool,
    warnings: &[String],
    total_matches: usize,
) -> (String, Vec<serde_json::Value>, bool) {
    if hits.is_empty() {
        let mut msg = if skip > 0 && total_matches > 0 {
            format!("No more matches (skip={skip} is past {total_matches} collected match(es)).")
        } else {
            "No matches found.".to_owned()
        };
        if !warnings.is_empty() {
            msg.push_str("\nWarnings:\n");
            for warn in warnings {
                push_fmt(&mut msg, format_args!("  - {warn}\n"));
            }
        }
        return (msg, Vec::new(), false);
    }

    let mut warnings_tail = String::new();
    if !warnings.is_empty() {
        warnings_tail.push_str("\nWarnings:\n");
        for warn in warnings {
            push_fmt(&mut warnings_tail, format_args!("  - {warn}\n"));
        }
    }
    // Reserve space for the pagination footer and warnings so total text output never exceeds
    // `MAX_AST_GREP_OUTPUT_BYTES` (`CS-37`).
    let reserved_tail_bytes = warnings_tail.len().saturating_add(96);
    let body_text_cap = MAX_AST_GREP_OUTPUT_BYTES.saturating_sub(reserved_tail_bytes);

    let mut out = String::new();
    let mut matches_json = Vec::with_capacity(hits.len());
    // Reserve 2 bytes for enclosing JSON array `[]`.
    let mut rendered_json_bytes: usize = 2;
    let mut current_path: Option<&str> = None;
    let mut output_capped = false;

    for hit in hits {
        let snippet = truncate_utf8_with_ellipsis(&hit.matched.text, MAX_MATCH_TEXT_BYTES);
        let captures_obj = bounded_captures(&hit.matched.captures);

        let mut block = String::new();
        if current_path != Some(hit.path.as_str()) {
            if current_path.is_some() {
                block.push('\n');
            }
            push_fmt(&mut block, format_args!("[{}]\n", hit.path));
        }

        let start = hit.matched.span.start;
        let end = hit.matched.span.end;
        push_fmt(
            &mut block,
            format_args!("{}:{}: {}\n", start.line, start.col, snippet),
        );
        if !captures_obj.is_empty() {
            let meta_pairs: Vec<String> = captures_obj
                .iter()
                .map(|(name, val)| format!("{name}={val}"))
                .collect();
            push_fmt(
                &mut block,
                format_args!("  meta: {}\n", meta_pairs.join(", ")),
            );
        }

        let match_obj = json!({
            "path": hit.path,
            "language": hit.language.canonical_name(),
            "start_line": start.line,
            "start_col": start.col,
            "end_line": end.line,
            "end_col": end.col,
            "byte_start": hit.matched.span.bytes.start,
            "byte_end": hit.matched.span.bytes.end,
            "text": snippet,
            "captures": captures_obj,
        });
        let sep_bytes = usize::from(!matches_json.is_empty());
        let match_json_bytes =
            serde_json::to_string(&match_obj).map_or(usize::MAX, |encoded| encoded.len());

        if out.len().saturating_add(block.len()) > body_text_cap
            || rendered_json_bytes
                .saturating_add(sep_bytes)
                .saturating_add(match_json_bytes)
                > MAX_AST_GREP_OUTPUT_BYTES
        {
            output_capped = true;
            break;
        }
        out.push_str(&block);
        current_path = Some(hit.path.as_str());
        rendered_json_bytes = rendered_json_bytes
            .saturating_add(sep_bytes)
            .saturating_add(match_json_bytes);
        matches_json.push(match_obj);
    }

    if has_more || output_capped {
        let next_skip = skip.saturating_add(matches_json.len());
        push_fmt(
            &mut out,
            format_args!("\nResult limit reached; narrow `path` or use `skip={next_skip}`.\n"),
        );
    }

    out.push_str(&warnings_tail);

    (out, matches_json, output_capped)
}

fn bounded_captures(
    captures: &BTreeMap<crate::pattern::MetaVarName, String>,
) -> BTreeMap<String, String> {
    let mut remaining = MAX_MATCH_CAPTURES_TOTAL_BYTES;
    let mut out = BTreeMap::new();
    for (name, val) in captures {
        let per_cap = MAX_MATCH_TEXT_BYTES.min(remaining);
        let bounded = truncate_utf8_with_ellipsis(val, per_cap);
        remaining = remaining.saturating_sub(bounded.len());
        out.insert(name.as_str().to_owned(), bounded);
    }
    out
}

fn push_fmt(out: &mut String, args: fmt::Arguments<'_>) {
    if out.write_fmt(args).is_err() {
        // Formatting into an in-memory `String` is infallible.
    }
}
