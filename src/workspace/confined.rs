//! Confined [`SafeDir`] traversal helpers authorizing every visited directory (including
//! concurrently created ancestors) through [`oms_sdk::HostCapProxy`] (`R13`, `B3`, `CS-34`).

use std::collections::BTreeSet;

use oms_contracts::{CapabilitySpec, RelativeResourcePath, ResourceHandleId, ToolInvocation};
use oms_platform_fs_safe::{
    DEFAULT_WALK_MAX_DEPTH, EntryKind, SafeDir, WalkConfig, WalkLimitReason, WalkReport,
    walk_confined,
};
use oms_sdk::{
    HostFsEntryKind, HostFsListRequest, HostFsReadRequest, HostFsStatRequest, SdkError,
    ToolExecutionContext,
    fs_grant::{authorize_fs_glob, authorize_fs_list, authorize_fs_read},
};

use super::{
    CandidateFile, DiscoveryOutcome, DiscoveryRequest, FencingEpochs, MAX_AST_FILE_BYTES,
    MAX_FILES_SCANNED, authorize_single_file_grants, authorize_walked_candidate, is_unsupported_op,
    map_fs_safe_error, resolve_walked_file_language, single_file_outcome, strip_scope_prefix,
};

/// Maximum top-level sibling exclusion rules synthesized for scoped local walks (`CS-37`).
const MAX_SIBLING_EXCLUSIONS: usize = 4_096;

/// Discover files strictly via [`oms_platform_fs_safe::walk_confined`] with `follow_symlinks: false`
/// AFTER verifying live fencing epochs and grants against [`oms_sdk::HostCapProxy`].
pub(super) async fn discover_via_confined_dir(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
    scope: &RelativeResourcePath,
    safe_dir: &SafeDir,
) -> Result<DiscoveryOutcome, SdkError> {
    let has_grants = !invocation.granted_capabilities.is_empty();
    let can_glob_dir = !has_grants
        || authorize_fs_glob(
            &invocation.granted_capabilities,
            req.root_handle,
            scope,
            true,
        );
    let can_list_dir =
        !has_grants || authorize_fs_list(&invocation.granted_capabilities, req.root_handle, scope);
    let can_traverse_dir = can_glob_dir || can_list_dir;
    let can_read_file = !has_grants
        || authorize_fs_read(&invocation.granted_capabilities, req.root_handle, scope, 1);

    if scope.is_root() {
        if !can_traverse_dir {
            return Err(SdkError::CapabilityDenied(format!(
                "AST traversal under `{}` on root `{}` denied by granted capabilities",
                scope.as_str(),
                req.root_handle
            )));
        }
        // Revalidate fencing epochs and root handle via broker before touching `safe_dir`.
        ctx.host_caps
            .fs_list(HostFsListRequest {
                root_handle: req.root_handle.clone(),
                relative_path: scope.clone(),
                max_entries: 1,
                lease_epoch: req.epochs.lease,
                policy_epoch: req.epochs.policy,
                capability_epoch: req.epochs.capability,
            })
            .await?;
        return walk_and_collect_confined(invocation, ctx, req, scope, safe_dir).await;
    }

    if !can_traverse_dir && !can_read_file {
        return Err(SdkError::CapabilityDenied(format!(
            "AST access to `{}` on root `{}` denied by granted capabilities",
            scope.as_str(),
            req.root_handle
        )));
    }

    // Single-file-only grant (`allow_list_dir: false`): authorize via `fs_stat` (or fallback
    // 1-byte `fs_read` probe) instead of requiring directory list/glob grants.
    if !can_traverse_dir {
        return authorize_single_file_confined(invocation, ctx, req, scope, safe_dir).await;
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

    let single_file_byte_len = match scope_list_res {
        Ok(_) => {
            let info = safe_dir
                .stat_entry(scope.as_str())
                .map_err(map_fs_safe_error)?;
            match info.kind {
                EntryKind::File => Some(info.size_bytes.unwrap_or(1)),
                EntryKind::Directory => None,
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
        Err(SdkError::InvalidArgument(_)) => {
            // Confirm via `stat_entry` that this is a regular file and NOT a symlink.
            let info = safe_dir
                .stat_entry(scope.as_str())
                .map_err(map_fs_safe_error)?;
            match info.kind {
                EntryKind::File => Some(info.size_bytes.unwrap_or(1)),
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

    if let Some(byte_len) = single_file_byte_len {
        authorize_single_file_grants(
            &invocation.granted_capabilities,
            req.root_handle,
            scope,
            byte_len,
            req.require_write,
        )?;
        return Ok(single_file_outcome(scope, req.language_override));
    }

    walk_and_collect_confined(invocation, ctx, req, scope, safe_dir).await
}

async fn authorize_single_file_confined(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
    scope: &RelativeResourcePath,
    safe_dir: &SafeDir,
) -> Result<DiscoveryOutcome, SdkError> {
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
                    Ok(single_file_outcome(scope, req.language_override))
                }
                Some(HostFsEntryKind::Symlink) => Err(SdkError::CapabilityDenied(format!(
                    "symlink target `{}` is blocked by workspace confinement",
                    scope.as_str()
                ))),
                Some(HostFsEntryKind::Directory) => Err(SdkError::CapabilityDenied(format!(
                    "AST directory traversal under `{}` on root `{}` denied by granted capabilities",
                    scope.as_str(),
                    req.root_handle
                ))),
                Some(HostFsEntryKind::Other) | None => Err(SdkError::InvalidArgument(format!(
                    "path `{}` is neither a regular file nor a directory",
                    scope.as_str()
                ))),
            }
        }
        Err(err) if is_unsupported_op(&err, "fs_stat") => {
            // Revalidate live epochs and confirm regular-file access via a 1-byte `fs_read` probe
            // before inspecting `safe_dir`.
            match ctx
                .host_caps
                .fs_read(HostFsReadRequest {
                    root_handle: req.root_handle.clone(),
                    relative_path: scope.clone(),
                    offset: 0,
                    max_bytes: 1,
                    lease_epoch: req.epochs.lease,
                    policy_epoch: req.epochs.policy,
                    capability_epoch: req.epochs.capability,
                })
                .await
            {
                Ok(_) => {
                    let info = safe_dir
                        .stat_entry(scope.as_str())
                        .map_err(map_fs_safe_error)?;
                    match info.kind {
                        EntryKind::File => {
                            authorize_single_file_grants(
                                &invocation.granted_capabilities,
                                req.root_handle,
                                scope,
                                info.size_bytes.unwrap_or(1),
                                req.require_write,
                            )?;
                            Ok(single_file_outcome(scope, req.language_override))
                        }
                        EntryKind::Symlink => Err(SdkError::CapabilityDenied(format!(
                            "symlink target `{}` is blocked by workspace confinement",
                            scope.as_str()
                        ))),
                        EntryKind::Directory => Err(SdkError::CapabilityDenied(format!(
                            "AST directory traversal under `{}` on root `{}` denied by granted capabilities",
                            scope.as_str(),
                            req.root_handle
                        ))),
                        EntryKind::Other => Err(SdkError::InvalidArgument(format!(
                            "path `{}` is not a regular file",
                            scope.as_str()
                        ))),
                    }
                }
                Err(SdkError::InvalidArgument(_)) => {
                    let info = safe_dir
                        .stat_entry(scope.as_str())
                        .map_err(map_fs_safe_error)?;
                    match info.kind {
                        EntryKind::Directory => Err(SdkError::CapabilityDenied(format!(
                            "AST directory traversal under `{}` on root `{}` denied by granted capabilities",
                            scope.as_str(),
                            req.root_handle
                        ))),
                        EntryKind::Symlink => Err(SdkError::CapabilityDenied(format!(
                            "symlink target `{}` is blocked by workspace confinement",
                            scope.as_str()
                        ))),
                        EntryKind::File | EntryKind::Other => Err(SdkError::InvalidArgument(
                            format!("path `{}` is not a regular file", scope.as_str()),
                        )),
                    }
                }
                Err(other) => Err(other),
            }
        }
        Err(other) => Err(other),
    }
}

async fn walk_and_collect_confined(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    req: &DiscoveryRequest<'_>,
    scope: &RelativeResourcePath,
    safe_dir: &SafeDir,
) -> Result<DiscoveryOutcome, SdkError> {
    let mut exclude_patterns = ancestor_sibling_exclusions(safe_dir, scope);
    if scope.is_root() {
        exclude_patterns.extend(req.filter_set.walk_exclude_patterns());
    }

    let report = walk_confined_authorized(
        &invocation.granted_capabilities,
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
        if !authorize_walked_candidate(
            &invocation.granted_capabilities,
            req.root_handle,
            &rel_path,
            entry.byte_len,
            req.require_write,
        ) {
            continue;
        }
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
/// (including any concurrently created ancestor directories) via [`oms_sdk::HostCapProxy::fs_list`]
/// before descending or accepting walk results (`R13`, `B3`, `CS-34`).
#[expect(
    clippy::too_many_arguments,
    reason = "authorized confined walk forwards explicit grants, root, scope, filters, and fencing epochs"
)]
async fn walk_confined_authorized(
    granted_capabilities: &[CapabilitySpec],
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
    let mut effective_excludes = exclude_patterns.to_vec();

    loop {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("confined walk cancelled".to_owned()));
        }

        let config = WalkConfig {
            max_depth: current_max_depth,
            max_entries: MAX_FILES_SCANNED.saturating_mul(2),
            follow_symlinks: false,
            include_hidden,
            exclude_patterns: effective_excludes.clone(),
            respect_gitignore_names: respect_gitignore,
        };
        let mut report = walk_confined(safe_dir, &config).map_err(map_fs_safe_error)?;

        let mut required_dirs: BTreeSet<String> = BTreeSet::new();
        let mut frontier_dirs: BTreeSet<String> = BTreeSet::new();

        for entry in &report.entries {
            let Some(rel_under_scope) = strip_scope_prefix(scope_dir, &entry.rel_path) else {
                continue;
            };
            collect_ancestor_dirs(
                scope_dir,
                rel_under_scope,
                &authorized_dirs,
                &mut required_dirs,
            );
            if entry.file_type == EntryKind::Directory {
                let entry_depth = entry.rel_path.split('/').count();
                if entry_depth >= current_max_depth {
                    frontier_dirs.insert(entry.rel_path.clone());
                } else if !authorized_dirs.contains(&entry.rel_path) {
                    required_dirs.insert(entry.rel_path.clone());
                }
            }
        }

        // Verify any concurrently created intermediate/ancestor directory before accepting `report`.
        authorize_dir_batch(
            granted_capabilities,
            ctx,
            root_handle,
            &required_dirs,
            &mut authorized_dirs,
            epochs,
        )
        .await?;

        // Partition frontier subdirectories by `authorize_fs_list`: non-recursive grants
        // (`allow_subdirectories: false`) skip unauthorized child directories instead of failing
        // the shallow walk or descending into ungranted subtrees.
        let mut authorized_frontier: BTreeSet<String> = BTreeSet::new();
        let mut denied_frontier: BTreeSet<String> = BTreeSet::new();
        for dir_str in frontier_dirs {
            let rel_path = RelativeResourcePath::parse(&dir_str).map_err(|err| {
                SdkError::CapabilityDenied(format!(
                    "cannot authorize confined directory `{dir_str}`: {err}"
                ))
            })?;
            if granted_capabilities.is_empty()
                || authorize_fs_list(granted_capabilities, root_handle, &rel_path)
            {
                authorized_frontier.insert(dir_str);
            } else {
                denied_frontier.insert(dir_str);
            }
        }

        let can_descend = current_max_depth < DEFAULT_WALK_MAX_DEPTH
            && report.limit_reason == Some(WalkLimitReason::MaxDepth)
            && !authorized_frontier.is_empty();

        if !can_descend {
            if report.limit_reason == Some(WalkLimitReason::MaxDepth)
                && authorized_frontier.is_empty()
                && scope_depth < DEFAULT_WALK_MAX_DEPTH
            {
                report.truncated = false;
                report.limit_reason = None;
            }
            report.sort_by_path();
            return Ok(report);
        }

        for denied_dir in denied_frontier {
            let escaped = format!("/{}", escape_glob_literal(&denied_dir));
            if !effective_excludes.contains(&escaped) {
                effective_excludes.push(escaped);
            }
        }

        authorize_dir_batch(
            granted_capabilities,
            ctx,
            root_handle,
            &authorized_frontier,
            &mut authorized_dirs,
            epochs,
        )
        .await?;
        current_max_depth = current_max_depth.saturating_add(1);
    }
}

fn collect_ancestor_dirs(
    scope_dir: &RelativeResourcePath,
    rel_under_scope: &str,
    authorized_dirs: &BTreeSet<String>,
    out_required: &mut BTreeSet<String>,
) {
    let mut cursor = rel_under_scope;
    while let Some((parent, _)) = cursor.rsplit_once('/') {
        let full_parent = if scope_dir.is_root() {
            parent.to_owned()
        } else {
            format!("{}/{parent}", scope_dir.as_str())
        };
        if !authorized_dirs.contains(&full_parent) {
            out_required.insert(full_parent);
        }
        cursor = parent;
    }
}

async fn authorize_dir_batch(
    granted_capabilities: &[CapabilitySpec],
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
        if !granted_capabilities.is_empty()
            && !authorize_fs_list(granted_capabilities, root_handle, &rel_path)
        {
            return Err(SdkError::CapabilityDenied(format!(
                "AST directory listing under `{dir_str}` on root `{root_handle}` denied by granted capabilities"
            )));
        }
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
