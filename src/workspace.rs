//! Confined workspace discovery, brokered bounded file reading, and transactional multi-file
//! commits with optimistic conflict detection and reverse-order rollback (`R13`, `B3`, `CS-37`).

mod confined;
mod grants;
mod io;

use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};

use oms_contracts::{
    CapabilityEpoch, CapabilitySpec, LeaseEpoch, PolicyEpoch, RelativeResourcePath,
    ResourceHandleId, ToolInvocation,
};
use oms_platform_fs_safe::{DEFAULT_WALK_MAX_DEPTH, FsSafeError, SafeDir};
use oms_sdk::{
    HostFsEntryKind, HostFsGlobRequest, HostFsListRequest, HostFsStatRequest, SdkError,
    ToolExecutionContext,
    fs_grant::{authorize_fs_glob, authorize_fs_list, authorize_fs_read, authorize_fs_stat},
};

use self::confined::discover_via_confined_dir;
pub(crate) use self::{
    grants::{
        authorize_fs_write, authorize_single_file_grants, authorize_walked_candidate,
        grant_effective_max_read_bytes, has_fs_write_scope_overlap,
    },
    io::{
        BrokerTextRead, CommitError, StagedFileWrite, commit_staged_writes, format_rollback_suffix,
        read_source_via_broker,
    },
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
    pub(crate) require_write: bool,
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
    if invocation.granted_capabilities.is_empty() {
        return Err(SdkError::CapabilityDenied(
            "AST filesystem access requires an explicit FsRead capability grant".to_owned(),
        ));
    }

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
            let has_grants = !invocation.granted_capabilities.is_empty();
            let can_glob_dir = !has_grants
                || authorize_fs_glob(&invocation.granted_capabilities, req.root_handle, scope);
            let can_list_dir = !has_grants
                || authorize_fs_list(&invocation.granted_capabilities, req.root_handle, scope);
            let can_traverse_dir = can_glob_dir || can_list_dir;
            let can_read_file = !has_grants
                || authorize_fs_read(&invocation.granted_capabilities, req.root_handle, scope, 1);
            let can_stat_scope = !has_grants
                || authorize_fs_stat(&invocation.granted_capabilities, req.root_handle, scope);

            if scope.is_root() && !can_traverse_dir {
                return Err(SdkError::CapabilityDenied(format!(
                    "AST traversal under `{}` on root `{}` denied by granted capabilities",
                    scope.as_str(),
                    req.root_handle
                )));
            }
            if !can_traverse_dir && !can_read_file {
                return Err(SdkError::CapabilityDenied(format!(
                    "AST access to `{}` on root `{}` denied by granted capabilities",
                    scope.as_str(),
                    req.root_handle
                )));
            }

            // Check whether explicit non-root scope is a regular file, symlink, or directory,
            // calling `fs_stat` only when `authorize_fs_stat` permits probing `scope` (`CS-34`).
            if !scope.is_root() {
                if can_stat_scope {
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
                                    authorize_single_file_grants(
                                        &invocation.granted_capabilities,
                                        req.root_handle,
                                        scope,
                                        stat.byte_size,
                                        req.require_write,
                                    )?;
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
                                Some(HostFsEntryKind::Directory) if !can_traverse_dir => {
                                    return Err(SdkError::CapabilityDenied(format!(
                                        "AST directory traversal under `{}` on root `{}` denied by granted capabilities",
                                        scope.as_str(),
                                        req.root_handle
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

                // Single-file-only grant when `fs_stat` was unavailable: avoid directory traversal
                // and let brokered `fs_read` revalidate regular-file access and size caps.
                if !can_traverse_dir {
                    authorize_single_file_grants(
                        &invocation.granted_capabilities,
                        req.root_handle,
                        scope,
                        1,
                        req.require_write,
                    )?;
                    return Ok(single_file_outcome(scope, req.language_override));
                }
            }

            if !req.respect_gitignore {
                if let Some(local) = maybe_local {
                    return discover_via_confined_dir(invocation, ctx, req, scope, &local.dir)
                        .await;
                }
                return Err(SdkError::InvalidArgument(
                    "`respect_gitignore: false` is not supported in brokered-only mode because HostFsGlobRequest enforces `.gitignore` rules; target a specific file via `path`, register a confined root, or omit `respect_gitignore`"
                        .to_owned(),
                ));
            }

            // When `authorize_fs_glob` denies (e.g. extension-restricted or non-recursive grants)
            // while `authorize_fs_list` permits `scope`, never call `HostCapProxy::fs_glob`; fall
            // back directly to `authorize_fs_list`-gated confined or brokered BFS traversal.
            if !can_glob_dir {
                return if let Some(local) = maybe_local {
                    discover_via_confined_dir(invocation, ctx, req, scope, &local.dir).await
                } else {
                    discover_via_broker_list_bfs(&invocation.granted_capabilities, ctx, req, scope)
                        .await
                };
            }

            let glob_res = ctx
                .host_caps
                .fs_glob(HostFsGlobRequest {
                    root_handle: req.root_handle.clone(),
                    relative_path: scope.clone(),
                    pattern: req.filter_set.broker_glob_pattern(scope.is_root()),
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
                        if !req.filter_set.matches_scoped(rel_str, rel_under_scope) {
                            continue;
                        }
                        let Some(language) =
                            resolve_walked_file_language(rel_str, req.language_override)
                        else {
                            continue;
                        };
                        if !authorize_walked_candidate(
                            &invocation.granted_capabilities,
                            req.root_handle,
                            &entry.relative_path,
                            entry.byte_size,
                            req.require_write,
                        ) {
                            continue;
                        }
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
                        discover_via_broker_list_bfs(
                            &invocation.granted_capabilities,
                            ctx,
                            req,
                            scope,
                        )
                        .await
                    }
                }
                Err(SdkError::InvalidArgument(_)) if !scope.is_root() => {
                    // Brokers map `NotADirectory` on `fs_glob` to `InvalidArgument` only after
                    // validating epochs and root handle; verify regular file via `fs_read`.
                    authorize_single_file_grants(
                        &invocation.granted_capabilities,
                        req.root_handle,
                        scope,
                        1,
                        req.require_write,
                    )?;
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
    granted_capabilities: &[CapabilitySpec],
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
    scope: &RelativeResourcePath,
) -> Result<DiscoveryOutcome, SdkError> {
    let mut queue: VecDeque<(RelativeResourcePath, usize)> = VecDeque::new();
    queue.push_back((scope.clone(), 0));
    let mut candidates = Vec::new();
    let mut truncated = false;
    let mut stat_supported = true;

    while let Some((dir_path, depth)) = queue.pop_front() {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("AST traversal cancelled".to_owned()));
        }
        if !granted_capabilities.is_empty()
            && !authorize_fs_list(granted_capabilities, req.root_handle, &dir_path)
        {
            return Err(SdkError::CapabilityDenied(format!(
                "AST directory listing under `{}` on root `{}` denied by granted capabilities",
                dir_path.as_str(),
                req.root_handle
            )));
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
                authorize_single_file_grants(
                    granted_capabilities,
                    req.root_handle,
                    scope,
                    1,
                    req.require_write,
                )?;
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
                if !granted_capabilities.is_empty()
                    && !authorize_fs_list(granted_capabilities, req.root_handle, &child_path)
                {
                    continue;
                }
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
            if !req.filter_set.matches_scoped(&child_str, rel_under_scope) {
                continue;
            }
            let Some(language) = resolve_walked_file_language(&child_str, req.language_override)
            else {
                continue;
            };
            if !authorize_walked_candidate(
                granted_capabilities,
                req.root_handle,
                &child_path,
                entry.byte_size,
                req.require_write,
            ) {
                continue;
            }
            // `fs_list` reports non-directory symlinks with `is_dir: false`; filter them out
            // eagerly via `fs_stat` when supported (otherwise `read_source_via_broker` skips
            // non-explicit symlinks cleanly instead of aborting the walk).
            if stat_supported {
                match ctx
                    .host_caps
                    .fs_stat(HostFsStatRequest {
                        root_handle: req.root_handle.clone(),
                        relative_path: child_path.clone(),
                        lease_epoch: req.epochs.lease,
                        policy_epoch: req.epochs.policy,
                        capability_epoch: req.epochs.capability,
                    })
                    .await
                {
                    Ok(stat) => {
                        if !stat.exists || stat.kind != Some(HostFsEntryKind::File) {
                            continue;
                        }
                    }
                    Err(err) if is_unsupported_op(&err, "fs_stat") => {
                        stat_supported = false;
                    }
                    Err(SdkError::NotFound(_)) => continue,
                    Err(err) => return Err(err),
                }
            }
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
