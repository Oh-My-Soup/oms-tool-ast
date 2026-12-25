//! Per-file and per-scope `granted_capabilities` enforcement helpers (`R13`, `B3`, `CS-34`).

use oms_contracts::{CapabilitySpec, RelativeResourcePath, ResourceHandleId};
use oms_sdk::{SdkError, fs_grant::authorize_fs_read};

/// Returns `true` when `req_path` equals or lies strictly beneath `subpath` (or `subpath` is
/// `None` / workspace root).
fn relative_path_within_prefix(
    subpath: Option<&RelativeResourcePath>,
    req_path: &RelativeResourcePath,
) -> bool {
    match subpath {
        None => true,
        Some(prefix) if prefix.is_root() => true,
        Some(prefix) => {
            let req = req_path.as_str();
            let pref = prefix.as_str();
            req == pref
                || req
                    .strip_prefix(pref)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    }
}

/// Returns `true` when a granted `subpath` and requested `scope` overlap (either `subpath`
/// covers `scope` or `scope` is an ancestor of `subpath`).
fn subpath_overlaps_scope(
    subpath: Option<&RelativeResourcePath>,
    scope: &RelativeResourcePath,
) -> bool {
    if scope.is_root() {
        return true;
    }
    match subpath {
        None => true,
        Some(prefix) if prefix.is_root() => true,
        Some(prefix) => {
            let req = scope.as_str();
            let pref = prefix.as_str();
            req == pref
                || req
                    .strip_prefix(pref)
                    .is_some_and(|rest| rest.starts_with('/'))
                || pref
                    .strip_prefix(req)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    }
}

/// Whether one of `granted_capabilities` permits writing `write_bytes` to `req_path` under
/// `req_root` (`R13`, `B3`, `CS-34`).
pub(crate) fn authorize_fs_write(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    write_bytes: u64,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsWrite {
            root_handle,
            subpath,
            max_write_bytes,
        } = cap
        else {
            continue;
        };
        if root_handle != req_root {
            continue;
        }
        if !relative_path_within_prefix(subpath.as_ref(), req_path) {
            continue;
        }
        if let Some(limit) = max_write_bytes {
            if write_bytes > *limit {
                continue;
            }
        }
        return true;
    }
    false
}

/// Whether at least one [`CapabilitySpec::FsWrite`] grant on `req_root` overlaps `scope`.
pub(crate) fn has_fs_write_scope_overlap(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    scope: &RelativeResourcePath,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsWrite {
            root_handle,
            subpath,
            ..
        } = cap
        else {
            continue;
        };
        if root_handle != req_root {
            continue;
        }
        if subpath_overlaps_scope(subpath.as_ref(), scope) {
            return true;
        }
    }
    false
}

/// Enforce per-file `FsRead` (and, when `require_write`, `FsWrite`) grants for an explicit
/// regular-file target (`R13`, `B3`, `CS-34`).
pub(crate) fn authorize_single_file_grants(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    byte_size: u64,
    require_write: bool,
) -> Result<(), SdkError> {
    if granted_capabilities.is_empty() {
        return Ok(());
    }
    if !authorize_fs_read(granted_capabilities, req_root, req_path, byte_size.max(1)) {
        return Err(SdkError::CapabilityDenied(format!(
            "AST file read on `{}` ({byte_size} bytes) under root `{req_root}` denied by granted capabilities",
            req_path.as_str()
        )));
    }
    if require_write && !authorize_fs_write(granted_capabilities, req_root, req_path, 0) {
        return Err(SdkError::CapabilityDenied(format!(
            "AST file write on `{}` under root `{req_root}` denied by granted capabilities",
            req_path.as_str()
        )));
    }
    Ok(())
}

/// Returns `true` when `granted_capabilities` permits admitting a directory-walked candidate
/// file for reading (and, when `require_write`, writing) (`R13`, `B3`, `CS-34`).
pub(crate) fn authorize_walked_candidate(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    byte_size: u64,
    require_write: bool,
) -> bool {
    if granted_capabilities.is_empty() {
        return true;
    }
    if !authorize_fs_read(granted_capabilities, req_root, req_path, byte_size.max(1)) {
        return false;
    }
    if require_write && !authorize_fs_write(granted_capabilities, req_root, req_path, 0) {
        return false;
    }
    true
}

/// Compute the effective maximum readable bytes permitted for `(req_root, req_path)` across all
/// matching [`CapabilitySpec::FsRead`] grants, failing closed with [`SdkError::CapabilityDenied`]
/// when `granted_capabilities` is non-empty and no grant permits reading `req_path`.
///
/// Returns `Ok(None)` when `granted_capabilities` is empty or at least one matching grant has no
/// `max_read_bytes` cap.
pub(crate) fn grant_effective_max_read_bytes(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
) -> Result<Option<usize>, SdkError> {
    if granted_capabilities.is_empty() {
        return Ok(None);
    }
    let mut any_match = false;
    let mut max_limit: Option<u64> = Some(0);
    for cap in granted_capabilities {
        if !authorize_fs_read(std::slice::from_ref(cap), req_root, req_path, 1) {
            continue;
        }
        any_match = true;
        if let CapabilitySpec::FsRead { constraints, .. } = cap {
            match (max_limit, constraints.max_read_bytes) {
                (_, None) => max_limit = None,
                (Some(curr), Some(limit)) => max_limit = Some(curr.max(limit)),
                (None, Some(_)) => {}
            }
        }
    }
    if !any_match {
        return Err(SdkError::CapabilityDenied(format!(
            "AST file read on `{}` under root `{req_root}` denied by granted capabilities",
            req_path.as_str()
        )));
    }
    Ok(max_limit.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX)))
}
