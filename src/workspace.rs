//! Confined workspace discovery, brokered bounded file reading, and transactional multi-file
//! commits with optimistic conflict detection and reverse-order rollback (`R13`, `B3`, `CS-37`).

mod io;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

use oms_contracts::{
    CapabilityEpoch, LeaseEpoch, PolicyEpoch, RelativeResourcePath, ResourceHandleId,
    ToolInvocation,
};
use oms_platform_fs_safe::{
    DEFAULT_WALK_MAX_DEPTH, EntryKind, FsSafeError, SafeDir, WalkConfig, WalkLimitReason,
    WalkReport, walk_confined,
};
use oms_sdk::{
    HostFsEntryKind, HostFsGlobRequest, HostFsListRequest, HostFsStatRequest, SdkError,
    ToolExecutionContext, fs_grant::authorize_fs_glob,
};

pub(crate) use self::io::{
    BrokerTextRead, CommitError, StagedFileWrite, commit_staged_writes, format_rollback_suffix,
    read_source_via_broker,
};
use crate::{
    glob_filter::{GlobFilterSet, has_hidden_component},
    language::Language,
};

/// Maximum single source file size inspected or rewritten by `ast_grep` / `ast_edit` (2 MiB, `CS-37`).
pub const MAX_AST_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of candidate files scanned in a single invocation (`CS-37`).
pub const MAX_FILES_SCANNED: usize = 5_000;

/// Maximum number of explicit path scopes passed in a single invocation (`CS-37`).
pub const MAX_SCOPE_PATHS: usize = 32;

/// Maximum entries fetched per brokered `fs_glob` call (`CS-37`).
const BROKER_GLOB_FETCH_CAP: u32 = 5_000;

/// Maximum entries fetched per `fs_list` call during BFS fallback (`CS-37`).
const BROKER_LIST_PAGE_CAP: u32 = 1_024;

/// Maximum directory depth for brokered `fs_list` BFS fallback (`CS-37`).
const BROKER_LIST_MAX_DEPTH: usize = DEFAULT_WALK_MAX_DEPTH;

/// Maximum top-level sibling exclusion rules synthesized for scoped local walks (`CS-37`).
const MAX_SIBLING_EXCLUSIONS: usize = 4_096;

/// Fencing epochs extracted from [`ToolInvocation::binding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FencingEpochs {
    pub(crate) lease: LeaseEpoch,
    pub(crate) policy: PolicyEpoch,
    pub(crate) capability: CapabilityEpoch,
}

impl FencingEpochs {
    pub(crate) fn from_invocation(invocation: &ToolInvocation) -> Self {
        match &invocation.binding {
            Some(binding) => Self {
                lease: binding.lease_epoch,
                policy: binding.policy_epoch,
                capability: binding.capability_epoch,
            },
            None => Self {
                lease: LeaseEpoch::initial(),
                policy: PolicyEpoch::initial(),
                capability: CapabilityEpoch::initial(),
            },
        }
    }
}

/// Mode controlling when a registered confined [`SafeDir`] is used for workspace traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfinedRootMode {
    /// Prefer `HostCapProxy::fs_glob`; fall back to `SafeDir::walk_confined` strictly when the
    /// proxy reports `fs_glob` unsupported.
    FallbackWhenUnsupported,
    /// Walk via `SafeDir::walk_confined` directly after revalidating fencing epochs and
    /// directory grants against `HostCapProxy`.
    Direct,
}

/// Registered confined root handle backing an optional in-process [`SafeDir`].
#[derive(Clone)]
pub(crate) struct RegisteredConfinedRoot {
    pub(crate) dir: Arc<SafeDir>,
    pub(crate) mode: ConfinedRootMode,
}

/// A discovered source candidate ready for AST parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CandidateFile {
    pub(crate) relative_path: RelativeResourcePath,
    pub(crate) language: Language,
    pub(crate) explicit_target: bool,
}

/// Result of confined workspace file discovery.
#[derive(Debug, Clone)]
pub(crate) struct DiscoveryOutcome {
    pub(crate) candidates: Vec<CandidateFile>,
    pub(crate) truncated: bool,
    pub(crate) warnings: Vec<String>,
}

/// Parameters controlling candidate file discovery.
pub(crate) struct DiscoveryRequest<'req> {
    pub(crate) root_handle: &'req ResourceHandleId,
    pub(crate) scopes: &'req [RelativeResourcePath],
    pub(crate) language_override: Option<Language>,
    pub(crate) filter_set: &'req GlobFilterSet,
    pub(crate) include_hidden: bool,
    pub(crate) respect_gitignore: bool,
    pub(crate) epochs: FencingEpochs,
    pub(crate) confined_root: Option<&'req RegisteredConfinedRoot>,
}

/// Parse an optional user-provided path string into a validated [`RelativeResourcePath`].
///
/// Maps `""` and `"."` to [`RelativeResourcePath::root`]; all other values are validated strictly
/// via [`RelativeResourcePath::parse`] (rejecting `..`, absolute paths, backslashes, NUL bytes,
/// and drive letters fail-closed).
pub(crate) fn parse_scope_path(raw: &str) -> Result<RelativeResourcePath, SdkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(RelativeResourcePath::root());
    }
    Ok(RelativeResourcePath::parse(trimmed)?)
}

/// Resolve scope path list from mutually exclusive optional `path` and `paths` arguments.
pub(crate) fn resolve_scope_paths(
    single_path: Option<&str>,
    multi_paths: Option<&[String]>,
) -> Result<Vec<RelativeResourcePath>, SdkError> {
    if single_path.is_some() && multi_paths.is_some() {
        return Err(SdkError::InvalidArgument(
            "specify either `path` or `paths`, not both".to_owned(),
        ));
    }
    let mut parsed = Vec::new();
    if let Some(raw_list) = multi_paths {
        if raw_list.is_empty() {
            return Err(SdkError::InvalidArgument(
                "`paths` must contain at least one path".to_owned(),
            ));
        }
        if raw_list.len() > MAX_SCOPE_PATHS {
            return Err(SdkError::InvalidArgument(format!(
                "too many paths ({} exceeds maximum of {MAX_SCOPE_PATHS})",
                raw_list.len()
            )));
        }
        for raw in raw_list {
            parsed.push(parse_scope_path(raw)?);
        }
    } else if let Some(raw) = single_path {
        parsed.push(parse_scope_path(raw)?);
    } else {
        parsed.push(RelativeResourcePath::root());
    }
    Ok(parsed)
}

/// Discover candidate source files beneath every scope in `req.scopes` in deterministic sorted
/// order, enforcing symlink refusal, fencing epochs, glob filtering, and language selection.
pub(crate) async fn discover_candidates(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
) -> Result<DiscoveryOutcome, SdkError> {
    let mut by_path: BTreeMap<String, CandidateFile> = BTreeMap::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for scope in req.scopes {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "AST file discovery cancelled".to_owned(),
            ));
        }
        let scope_outcome = discover_single_scope(invocation, ctx, req, scope).await?;
        truncated = truncated || scope_outcome.truncated;
        warnings.extend(scope_outcome.warnings);
        for candidate in scope_outcome.candidates {
            if by_path.len() >= MAX_FILES_SCANNED {
                truncated = true;
                break;
            }
            by_path
                .entry(candidate.relative_path.as_str().to_owned())
                .or_insert(candidate);
        }
    }

    Ok(DiscoveryOutcome {
        candidates: by_path.into_values().collect(),
        truncated,
        warnings,
    })
}

async fn discover_single_scope(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
    scope: &RelativeResourcePath,
) -> Result<DiscoveryOutcome, SdkError> {
    match req.confined_root {
        Some(local) if local.mode == ConfinedRootMode::Direct => {
            discover_via_confined_dir(invocation, ctx, req, scope, &local.dir).await
        }
        maybe_local => {
            // Check whether explicit non-root scope is a regular file, symlink, or directory.
            if !scope.is_root() {
                match ctx
                    .host_caps
                    .fs_stat(HostFsStatRequest {
                        root_handle: req.root_handle.clone(),
                        relative_path: scope.clone(),
                        lease_epoch: req.epochs.lease,
                        policy_epoch: req.epochs.policy,
                        capability_epoch: req.epochs.capability,
                    })
                    .await
                {
                    Ok(stat) => {
                        if !stat.exists {
                            return Err(SdkError::NotFound(format!(
                                "path `{}` does not exist under root `{}`",
                                scope.as_str(),
                                req.root_handle
                            )));
                        }
                        match stat.kind {
                            Some(HostFsEntryKind::File) => {
                                return Ok(single_file_outcome(scope, req.language_override));
                            }
                            Some(HostFsEntryKind::Symlink) => {
                                return Err(SdkError::CapabilityDenied(format!(
                                    "symlink target `{}` is blocked by workspace confinement",
                                    scope.as_str()
                                )));
                            }
                            Some(HostFsEntryKind::Other) => {
                                return Err(SdkError::InvalidArgument(format!(
                                    "path `{}` is neither a regular file nor a directory",
                                    scope.as_str()
                                )));
                            }
                            Some(HostFsEntryKind::Directory) | None => {}
                        }
                    }
                    Err(err) if is_unsupported_op(&err, "fs_stat") => {
                        // Proxy lacks `fs_stat`; probe via `fs_list` / `fs_read` below.
                    }
                    Err(err) => return Err(err),
                }
            }

            if !req.respect_gitignore {
                if let Some(local) = maybe_local {
                    return discover_via_confined_dir(invocation, ctx, req, scope, &local.dir)
                        .await;
                }
            }

            let glob_res = ctx
                .host_caps
                .fs_glob(HostFsGlobRequest {
                    root_handle: req.root_handle.clone(),
                    relative_path: scope.clone(),
                    pattern: req.filter_set.broker_glob_pattern(),
                    max_results: BROKER_GLOB_FETCH_CAP,
                    include_hidden: req.include_hidden,
                    lease_epoch: req.epochs.lease,
                    policy_epoch: req.epochs.policy,
                    capability_epoch: req.epochs.capability,
                })
                .await;

            match glob_res {
                Ok(resp) => {
                    let mut candidates = Vec::new();
                    for entry in resp.entries {
                        if entry.kind != HostFsEntryKind::File {
                            continue;
                        }
                        if entry.byte_size > MAX_AST_FILE_BYTES as u64 {
                            continue;
                        }
                        let rel_str = entry.relative_path.as_str();
                        let Some(rel_under_scope) = strip_scope_prefix(scope, rel_str) else {
                            continue;
                        };
                        if !req.include_hidden && has_hidden_component(rel_under_scope) {
                            continue;
                        }
                        if !req.filter_set.matches(rel_under_scope) {
                            continue;
                        }
                        let Some(language) =
                            resolve_walked_file_language(rel_str, req.language_override)
                        else {
                            continue;
                        };
                        candidates.push(CandidateFile {
                            relative_path: entry.relative_path,
                            language,
                            explicit_target: false,
                        });
                    }
                    Ok(DiscoveryOutcome {
                        candidates,
                        truncated: resp.truncated,
                        warnings: Vec::new(),
                    })
                }
                Err(err) if is_unsupported_op(&err, "fs_glob") => {
                    if let Some(local) = maybe_local {
                        discover_via_confined_dir(invocation, ctx, req, scope, &local.dir).await
                    } else {
                        discover_via_broker_list_bfs(ctx, req, scope).await
                    }
                }
                Err(SdkError::InvalidArgument(_)) if !scope.is_root() => {
                    // Brokers map `NotADirectory` on `fs_glob` to `InvalidArgument` only after
                    // validating epochs and root handle; verify regular file via `fs_read`.
                    Ok(single_file_outcome(scope, req.language_override))
                }
                Err(err) => Err(err),
            }
        }
    }
}

fn single_file_outcome(
    scope: &RelativeResourcePath,
    language_override: Option<Language>,
) -> DiscoveryOutcome {
    let Some(language) = language_override.or_else(|| Language::from_path(scope.as_str())) else {
        return DiscoveryOutcome {
            candidates: Vec::new(),
            truncated: false,
            warnings: vec![format!(
                "{}: unable to infer language from extension; pass `lang` explicitly",
                scope.as_str()
            )],
        };
    };
    DiscoveryOutcome {
        candidates: vec![CandidateFile {
            relative_path: scope.clone(),
            language,
            explicit_target: true,
        }],
        truncated: false,
        warnings: Vec::new(),
    }
}

/// Fallback recursive BFS over [`oms_sdk::HostCapProxy::fs_list`] for minimal proxies that only
/// implement `fs_read` and `fs_list`.
async fn discover_via_broker_list_bfs(
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
    scope: &RelativeResourcePath,
) -> Result<DiscoveryOutcome, SdkError> {
    let mut queue: VecDeque<(RelativeResourcePath, usize)> = VecDeque::new();
    queue.push_back((scope.clone(), 0));
    let mut candidates = Vec::new();
    let mut truncated = false;

    while let Some((dir_path, depth)) = queue.pop_front() {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("AST traversal cancelled".to_owned()));
        }
        let listing = match ctx
            .host_caps
            .fs_list(HostFsListRequest {
                root_handle: req.root_handle.clone(),
                relative_path: dir_path.clone(),
                max_entries: BROKER_LIST_PAGE_CAP,
                lease_epoch: req.epochs.lease,
                policy_epoch: req.epochs.policy,
                capability_epoch: req.epochs.capability,
            })
            .await
        {
            Ok(resp) => resp,
            Err(SdkError::InvalidArgument(_)) if depth == 0 && !scope.is_root() => {
                // Single-file target when `fs_stat` and `fs_glob` are absent.
                return Ok(single_file_outcome(scope, req.language_override));
            }
            Err(err) => return Err(err),
        };
        if listing.truncated {
            truncated = true;
        }
        for entry in listing.entries {
            if !req.include_hidden && entry.name.starts_with('.') {
                continue;
            }
            if req.respect_gitignore && entry.name == ".git" {
                continue;
            }
            let child_str = if dir_path.is_root() {
                entry.name.clone()
            } else {
                format!("{}/{}", dir_path.as_str(), entry.name)
            };
            let Ok(child_path) = RelativeResourcePath::parse(&child_str) else {
                continue;
            };
            if entry.is_dir {
                if depth < BROKER_LIST_MAX_DEPTH {
                    queue.push_back((child_path, depth.saturating_add(1)));
                } else {
                    truncated = true;
                }
                continue;
            }
            if entry.byte_size > MAX_AST_FILE_BYTES as u64 {
                continue;
            }
            let Some(rel_under_scope) = strip_scope_prefix(scope, &child_str) else {
                continue;
            };
            if !req.filter_set.matches(rel_under_scope) {
                continue;
            }
            let Some(language) = resolve_walked_file_language(&child_str, req.language_override)
            else {
                continue;
            };
            if candidates.len() >= MAX_FILES_SCANNED {
                truncated = true;
                return Ok(DiscoveryOutcome {
                    candidates,
                    truncated,
                    warnings: Vec::new(),
                });
            }
            candidates.push(CandidateFile {
                relative_path: child_path,
                language,
                explicit_target: false,
            });
        }
    }

    Ok(DiscoveryOutcome {
        candidates,
        truncated,
        warnings: Vec::new(),
    })
}

/// Discover files strictly via [`oms_platform_fs_safe::walk_confined`] with `follow_symlinks: false`
/// AFTER verifying live fencing epochs and directory grants against [`oms_sdk::HostCapProxy`].
async fn discover_via_confined_dir(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
    scope: &RelativeResourcePath,
    safe_dir: &SafeDir,
) -> Result<DiscoveryOutcome, SdkError> {
    if !invocation.granted_capabilities.is_empty()
        && !authorize_fs_glob(
            &invocation.granted_capabilities,
            req.root_handle,
            scope,
            true,
        )
    {
        return Err(SdkError::CapabilityDenied(format!(
            "AST traversal under `{}` on root `{}` denied by granted capabilities",
            scope.as_str(),
            req.root_handle
        )));
    }

    // Revalidate fencing epochs and root handle via broker before touching `safe_dir`.
    let scope_list_res = ctx
        .host_caps
        .fs_list(HostFsListRequest {
            root_handle: req.root_handle.clone(),
            relative_path: scope.clone(),
            max_entries: 1,
            lease_epoch: req.epochs.lease,
            policy_epoch: req.epochs.policy,
            capability_epoch: req.epochs.capability,
        })
        .await;

    let is_single_file = match scope_list_res {
        Ok(_) if !scope.is_root() => {
            let info = safe_dir
                .stat_entry(scope.as_str())
                .map_err(map_fs_safe_error)?;
            match info.kind {
                EntryKind::File => true,
                EntryKind::Directory => false,
                EntryKind::Symlink => {
                    return Err(SdkError::CapabilityDenied(format!(
                        "symlink target `{}` is blocked by workspace confinement",
                        scope.as_str()
                    )));
                }
                EntryKind::Other => {
                    return Err(SdkError::InvalidArgument(format!(
                        "path `{}` is neither a regular file nor a directory",
                        scope.as_str()
                    )));
                }
            }
        }
        Ok(_) => false,
        Err(SdkError::InvalidArgument(_)) if !scope.is_root() => {
            // Confirm via `stat_entry` that this is a regular file and NOT a symlink!
            let info = safe_dir
                .stat_entry(scope.as_str())
                .map_err(map_fs_safe_error)?;
            match info.kind {
                EntryKind::File => true,
                EntryKind::Symlink => {
                    return Err(SdkError::CapabilityDenied(format!(
                        "symlink target `{}` is blocked by workspace confinement",
                        scope.as_str()
                    )));
                }
                EntryKind::Directory | EntryKind::Other => {
                    return Err(SdkError::InvalidArgument(format!(
                        "path `{}` is not a regular file",
                        scope.as_str()
                    )));
                }
            }
        }
        Err(err) => return Err(err),
    };

    if is_single_file {
        return Ok(single_file_outcome(scope, req.language_override));
    }

    let mut exclude_patterns = ancestor_sibling_exclusions(safe_dir, scope);
    if scope.is_root() {
        exclude_patterns.extend(req.filter_set.walk_exclude_patterns());
    }

    let report = walk_confined_authorized(
        ctx,
        safe_dir,
        req.root_handle,
        scope,
        &exclude_patterns,
        req.include_hidden,
        req.respect_gitignore,
        req.epochs,
    )
    .await?;

    let mut candidates = Vec::new();
    let mut truncated = report.truncated;

    for entry in report.entries {
        if entry.file_type != EntryKind::File {
            continue;
        }
        if entry.byte_len > MAX_AST_FILE_BYTES as u64 {
            continue;
        }
        let Some(rel_under_scope) = strip_scope_prefix(scope, &entry.rel_path) else {
            continue;
        };
        if !req.filter_set.matches(rel_under_scope) {
            continue;
        }
        let Some(language) = resolve_walked_file_language(&entry.rel_path, req.language_override)
        else {
            continue;
        };
        let rel_path = RelativeResourcePath::parse(&entry.rel_path).map_err(|err| {
            SdkError::CapabilityDenied(format!(
                "confined entry `{}` failed path validation: {err}",
                entry.rel_path
            ))
        })?;
        if candidates.len() >= MAX_FILES_SCANNED {
            truncated = true;
            break;
        }
        candidates.push(CandidateFile {
            relative_path: rel_path,
            language,
            explicit_target: false,
        });
    }

    Ok(DiscoveryOutcome {
        candidates,
        truncated,
        warnings: Vec::new(),
    })
}

/// Iterative-deepening wrapper around [`walk_confined`] authorizing every visited subdirectory
/// via [`oms_sdk::HostCapProxy::fs_list`] before descending (`R13`, `B3`, `CS-34`).
#[expect(
    clippy::too_many_arguments,
    reason = "authorized confined walk forwards explicit root, scope, filters, and fencing epochs"
)]
async fn walk_confined_authorized(
    ctx: &ToolExecutionContext,
    safe_dir: &SafeDir,
    root_handle: &ResourceHandleId,
    scope_dir: &RelativeResourcePath,
    exclude_patterns: &[String],
    include_hidden: bool,
    respect_gitignore: bool,
    epochs: FencingEpochs,
) -> Result<WalkReport, SdkError> {
    let scope_depth = if scope_dir.is_root() {
        0
    } else {
        scope_dir.segments().count()
    };
    let mut current_max_depth = scope_depth.saturating_add(1).min(DEFAULT_WALK_MAX_DEPTH);
    let mut authorized_dirs: BTreeSet<String> = BTreeSet::new();
    authorized_dirs.insert(scope_dir.as_str().to_owned());

    loop {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("confined walk cancelled".to_owned()));
        }

        let config = WalkConfig {
            max_depth: current_max_depth,
            max_entries: MAX_FILES_SCANNED.saturating_mul(2),
            follow_symlinks: false,
            include_hidden,
            exclude_patterns: exclude_patterns.to_vec(),
            respect_gitignore_names: respect_gitignore,
        };
        let mut report = walk_confined(safe_dir, &config).map_err(map_fs_safe_error)?;

        let mut required_dirs: BTreeSet<String> = BTreeSet::new();
        let mut frontier_dirs: BTreeSet<String> = BTreeSet::new();

        for entry in &report.entries {
            if strip_scope_prefix(scope_dir, &entry.rel_path).is_none() {
                continue;
            }
            if entry.file_type == EntryKind::Directory {
                let entry_depth = entry.rel_path.split('/').count();
                if entry_depth >= current_max_depth {
                    frontier_dirs.insert(entry.rel_path.clone());
                } else if !authorized_dirs.contains(&entry.rel_path) {
                    required_dirs.insert(entry.rel_path.clone());
                }
            }
        }

        authorize_dir_batch(
            ctx,
            root_handle,
            &required_dirs,
            &mut authorized_dirs,
            epochs,
        )
        .await?;

        let can_descend = current_max_depth < DEFAULT_WALK_MAX_DEPTH
            && report.limit_reason == Some(WalkLimitReason::MaxDepth)
            && !frontier_dirs.is_empty();

        if !can_descend {
            if report.limit_reason == Some(WalkLimitReason::MaxDepth)
                && frontier_dirs.is_empty()
                && scope_depth < DEFAULT_WALK_MAX_DEPTH
            {
                report.truncated = false;
                report.limit_reason = None;
            }
            report.sort_by_path();
            return Ok(report);
        }

        authorize_dir_batch(
            ctx,
            root_handle,
            &frontier_dirs,
            &mut authorized_dirs,
            epochs,
        )
        .await?;
        current_max_depth = current_max_depth.saturating_add(1);
    }
}

async fn authorize_dir_batch(
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    dirs: &BTreeSet<String>,
    authorized_dirs: &mut BTreeSet<String>,
    epochs: FencingEpochs,
) -> Result<(), SdkError> {
    for dir_str in dirs {
        if authorized_dirs.contains(dir_str) {
            continue;
        }
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("confined walk cancelled".to_owned()));
        }
        let rel_path = RelativeResourcePath::parse(dir_str).map_err(|err| {
            SdkError::CapabilityDenied(format!(
                "cannot authorize confined directory `{dir_str}`: {err}"
            ))
        })?;
        ctx.host_caps
            .fs_list(HostFsListRequest {
                root_handle: root_handle.clone(),
                relative_path: rel_path,
                max_entries: 1,
                lease_epoch: epochs.lease,
                policy_epoch: epochs.policy,
                capability_epoch: epochs.capability,
            })
            .await?;
        authorized_dirs.insert(dir_str.clone());
    }
    Ok(())
}

fn resolve_walked_file_language(
    rel_path: &str,
    language_override: Option<Language>,
) -> Option<Language> {
    let inferred = Language::from_path(rel_path);
    match (language_override, inferred) {
        (None, found) => found,
        (Some(requested), Some(found)) if found.compatible_with_override(requested) => {
            Some(requested)
        }
        (Some(_), _) => None,
    }
}

fn strip_scope_prefix<'path>(
    scope_dir: &RelativeResourcePath,
    entry_rel_path: &'path str,
) -> Option<&'path str> {
    if scope_dir.is_root() {
        return Some(entry_rel_path);
    }
    let prefix = scope_dir.as_str();
    entry_rel_path
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
}

fn ancestor_sibling_exclusions(
    safe_dir: &SafeDir,
    scope_dir: &RelativeResourcePath,
) -> Vec<String> {
    if scope_dir.is_root() {
        return Vec::new();
    }
    let mut exclusions = Vec::new();
    let mut parent_rel = String::new();
    let mut escaped_parent = String::new();

    for segment in scope_dir.segments() {
        let remaining = MAX_SIBLING_EXCLUSIONS.saturating_sub(exclusions.len());
        if remaining == 0 {
            break;
        }
        if let Ok(entries) = safe_dir.list_dir_bounded(&parent_rel, remaining) {
            for entry in entries {
                if entry.name == segment {
                    continue;
                }
                let escaped_name = escape_glob_literal(&entry.name);
                if escaped_parent.is_empty() {
                    exclusions.push(format!("/{escaped_name}"));
                } else {
                    exclusions.push(format!("/{escaped_parent}/{escaped_name}"));
                }
            }
        }
        let escaped_seg = escape_glob_literal(segment);
        if parent_rel.is_empty() {
            parent_rel.push_str(segment);
            escaped_parent.push_str(&escaped_seg);
        } else {
            parent_rel.push('/');
            parent_rel.push_str(segment);
            escaped_parent.push('/');
            escaped_parent.push_str(&escaped_seg);
        }
    }
    exclusions
}

fn escape_glob_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn is_unsupported_op(error: &SdkError, op_name: &str) -> bool {
    matches!(error, SdkError::CapabilityDenied(msg) if msg.contains(op_name) && msg.contains("not supported"))
}

pub(crate) fn map_fs_safe_error(error: FsSafeError) -> SdkError {
    match error {
        FsSafeError::PathTraversal { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::PermissionDenied { .. }
        | FsSafeError::ReservedMetadataPath { .. } => SdkError::CapabilityDenied(error.to_string()),
        FsSafeError::NotFound { .. } => SdkError::NotFound(error.to_string()),
        FsSafeError::InvalidPath { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. } => SdkError::InvalidArgument(error.to_string()),
        other => SdkError::Internal(other.to_string()),
    }
}
