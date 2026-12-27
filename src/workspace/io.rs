//! Brokered bounded file reading and two-phase transactional multi-file commits with
//! optimistic conflict detection and reverse-order rollback (`R13`, `B3`, `CS-37`).

use oms_contracts::{CapabilitySpec, RelativeResourcePath, ResourceHandleId};
use oms_sdk::{HostFsReadRequest, HostFsWriteRequest, SdkError, ToolExecutionContext};

use super::{
    FencingEpochs, MAX_AST_FILE_BYTES, authorize_fs_write, grant_effective_max_read_bytes,
};

/// Per-chunk read cap issued to [`oms_sdk::HostCapProxy::fs_read`].
const BROKER_READ_CHUNK_BYTES: u32 = 512 * 1024;

/// Maximum sequential `fs_read` chunks per file (`CS-37`).
const MAX_READ_CHUNKS: usize = 16;

/// Maximum bytes sniffed for NUL bytes to skip binary files cleanly.
const BINARY_SNIFF_BYTES: usize = 8_192;

/// Outcome of reading a UTF-8 source file through the host capability broker.
pub(crate) enum BrokerTextRead {
    /// Successfully loaded UTF-8 text and its exact raw byte representation.
    Text { text: String, raw_bytes: Vec<u8> },
    /// Skipped cleanly (binary, non-UTF-8, oversized, or disappeared concurrently).
    Skipped(String),
}

/// Read a single regular file strictly through [`oms_sdk::HostCapProxy::fs_read`] up to
/// [`MAX_AST_FILE_BYTES`] while enforcing `granted_capabilities` (`R13`, `B3`, `CS-37`).
pub(crate) async fn read_source_via_broker(
    granted_capabilities: &[CapabilitySpec],
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    epochs: FencingEpochs,
    strict_missing: bool,
) -> Result<BrokerTextRead, SdkError> {
    let raw_bytes = match read_bytes_via_broker(
        granted_capabilities,
        ctx,
        root_handle,
        relative_path,
        MAX_AST_FILE_BYTES,
        epochs,
        if strict_missing {
            ReadMode::Strict
        } else {
            ReadMode::Walk
        },
    )
    .await?
    {
        BrokerBytesRead::Bytes(bytes) => bytes,
        BrokerBytesRead::Skipped(reason) => return Ok(BrokerTextRead::Skipped(reason)),
    };

    if looks_binary(&raw_bytes) {
        return Ok(BrokerTextRead::Skipped(format!(
            "{}: skipped binary file",
            relative_path.as_str()
        )));
    }
    let Ok(text) = String::from_utf8(raw_bytes.clone()) else {
        return Ok(BrokerTextRead::Skipped(format!(
            "{}: skipped non-UTF-8 file",
            relative_path.as_str()
        )));
    };
    Ok(BrokerTextRead::Text { text, raw_bytes })
}

enum BrokerBytesRead {
    Bytes(Vec<u8>),
    Skipped(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    Walk,
    Strict,
    // Cancellation may itself have triggered cleanup. Still enforce grants and epochs.
    Rollback,
}

async fn read_bytes_via_broker(
    granted_capabilities: &[CapabilitySpec],
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    max_bytes: usize,
    epochs: FencingEpochs,
    mode: ReadMode,
) -> Result<BrokerBytesRead, SdkError> {
    let strict_missing = mode != ReadMode::Walk;
    let grant_cap =
        match grant_effective_max_read_bytes(granted_capabilities, root_handle, relative_path) {
            Ok(cap) => cap,
            Err(err) => {
                if strict_missing {
                    return Err(err);
                }
                return Ok(BrokerBytesRead::Skipped(format!(
                    "{}: skipped file denied by granted capabilities",
                    relative_path.as_str()
                )));
            }
        };
    let (effective_max_bytes, capped_by_grant) = match grant_cap {
        Some(limit) if limit <= max_bytes => (limit, true),
        _ => (max_bytes, false),
    };

    let mut buffer = Vec::new();
    let mut reached_eof = false;

    for _ in 0..MAX_READ_CHUNKS {
        if mode != ReadMode::Rollback && ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled("AST file read cancelled".to_owned()));
        }
        let remaining = effective_max_bytes.saturating_sub(buffer.len());
        if remaining == 0 {
            return handle_read_byte_limit_exceeded(
                relative_path,
                effective_max_bytes,
                capped_by_grant,
                strict_missing,
            );
        }
        let chunk_want = if capped_by_grant {
            remaining
        } else {
            remaining.saturating_add(1)
        };
        let chunk_cap = u32::try_from(chunk_want.min(BROKER_READ_CHUNK_BYTES as usize))
            .unwrap_or(BROKER_READ_CHUNK_BYTES);

        let resp = match ctx
            .host_caps
            .fs_read(HostFsReadRequest {
                root_handle: root_handle.clone(),
                relative_path: relative_path.clone(),
                offset: buffer.len() as u64,
                max_bytes: chunk_cap,
                lease_epoch: epochs.lease,
                policy_epoch: epochs.policy,
                capability_epoch: epochs.capability,
            })
            .await
        {
            Ok(resp) => resp,
            Err(SdkError::NotFound(_)) if !strict_missing => {
                return Ok(BrokerBytesRead::Skipped(format!(
                    "{}: file disappeared during traversal",
                    relative_path.as_str()
                )));
            }
            Err(ref err) if !strict_missing && is_symlink_or_non_regular_error(err) => {
                return Ok(BrokerBytesRead::Skipped(format!(
                    "{}: skipped symlink or non-regular entry during traversal",
                    relative_path.as_str()
                )));
            }
            Err(err) => return Err(err),
        };

        let chunk_empty = resp.content.is_empty();
        buffer.extend_from_slice(&resp.content);

        if usize::try_from(resp.total_size).map_or(true, |total| total > effective_max_bytes)
            || buffer.len() > effective_max_bytes
            || (capped_by_grant && !resp.eof && buffer.len() >= effective_max_bytes)
        {
            return handle_read_byte_limit_exceeded(
                relative_path,
                effective_max_bytes,
                capped_by_grant,
                strict_missing,
            );
        }

        if resp.eof {
            reached_eof = true;
            break;
        }
        if chunk_empty {
            break;
        }
    }

    if !reached_eof {
        return Ok(BrokerBytesRead::Skipped(format!(
            "{}: exceeded read chunk ceiling",
            relative_path.as_str()
        )));
    }
    Ok(BrokerBytesRead::Bytes(buffer))
}

fn handle_read_byte_limit_exceeded(
    relative_path: &RelativeResourcePath,
    limit: usize,
    capped_by_grant: bool,
    strict_missing: bool,
) -> Result<BrokerBytesRead, SdkError> {
    if capped_by_grant && strict_missing {
        return Err(SdkError::CapabilityDenied(format!(
            "AST file read on `{}` exceeded granted max_read_bytes of {limit}",
            relative_path.as_str()
        )));
    }
    Ok(BrokerBytesRead::Skipped(format!(
        "{}: exceeds maximum AST file size of {limit} bytes",
        relative_path.as_str()
    )))
}

/// Staged file write prepared in Phase 1 before mutating disk.
#[derive(Debug, Clone)]
pub(crate) struct StagedFileWrite {
    pub(crate) path: RelativeResourcePath,
    pub(crate) original_bytes: Vec<u8>,
    pub(crate) new_bytes: Vec<u8>,
}

/// Failure during atomic multi-file commit after rolling back previously written files.
#[derive(Debug)]
pub(crate) enum CommitError {
    /// Hard host security / epoch / cancellation error (with optional rollback detail).
    Security(SdkError),
    /// A file diverged on disk between staging and commit, triggering rollback.
    Conflict {
        path: String,
        rolled_back: usize,
        rollback_errors: Vec<String>,
    },
    /// A write failed with a non-security error, triggering rollback.
    WriteFailure {
        path: String,
        reason: String,
        rolled_back: usize,
        rollback_errors: Vec<String>,
    },
}

/// Recheck each file before writing. On failure, try to restore earlier files in reverse
/// order, but only while their contents still match this commit's output. The broker
/// does not offer an atomic compare-and-write, so both checks are optimistic.
pub(crate) async fn commit_staged_writes(
    granted_capabilities: &[CapabilitySpec],
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    epochs: FencingEpochs,
    staged: &[StagedFileWrite],
) -> Result<(), CommitError> {
    for (index, file) in staged.iter().enumerate() {
        let (written, _) = staged.split_at(index);
        let rollback =
            || roll_back_written(granted_capabilities, ctx, root_handle, epochs, written);
        if ctx.cancel.is_cancelled() {
            let rollback_errors = rollback().await;
            let suffix = format_rollback_suffix(written.len(), &rollback_errors);
            return Err(CommitError::Security(SdkError::Cancelled(format!(
                "ast_edit cancelled during commit{suffix}"
            ))));
        }

        if !granted_capabilities.is_empty()
            && !authorize_fs_write(
                granted_capabilities,
                root_handle,
                &file.path,
                file.new_bytes.len() as u64,
            )
        {
            let rollback_errors = rollback().await;
            let suffix = format_rollback_suffix(written.len(), &rollback_errors);
            return Err(CommitError::Security(SdkError::CapabilityDenied(format!(
                "AST file write of {} bytes to `{}` under root `{root_handle}` denied by granted capabilities{suffix}",
                file.new_bytes.len(),
                file.path.as_str()
            ))));
        }

        // Optimistic concurrency check: re-read right before writing to detect conflicts.
        let current_bytes = match read_bytes_via_broker(
            granted_capabilities,
            ctx,
            root_handle,
            &file.path,
            MAX_AST_FILE_BYTES,
            epochs,
            ReadMode::Strict,
        )
        .await
        {
            Ok(BrokerBytesRead::Bytes(bytes)) => bytes,
            Ok(BrokerBytesRead::Skipped(reason)) => {
                let rollback_errors = rollback().await;
                return Err(CommitError::WriteFailure {
                    path: file.path.as_str().to_owned(),
                    reason,
                    rolled_back: written.len(),
                    rollback_errors,
                });
            }
            Err(err) => {
                let rollback_errors = rollback().await;
                return Err(map_commit_sdk_error(
                    err,
                    file.path.as_str(),
                    written.len(),
                    rollback_errors,
                ));
            }
        };

        if current_bytes != file.original_bytes {
            let rollback_errors = rollback().await;
            return Err(CommitError::Conflict {
                path: file.path.as_str().to_owned(),
                rolled_back: written.len(),
                rollback_errors,
            });
        }

        if let Err(err) = ctx
            .host_caps
            .fs_write(HostFsWriteRequest {
                root_handle: root_handle.clone(),
                relative_path: file.path.clone(),
                content: file.new_bytes.clone(),
                create_parents: false,
                overwrite: true,
                lease_epoch: epochs.lease,
                policy_epoch: epochs.policy,
                capability_epoch: epochs.capability,
            })
            .await
        {
            let rollback_errors = rollback().await;
            return Err(map_commit_sdk_error(
                err,
                file.path.as_str(),
                written.len(),
                rollback_errors,
            ));
        }
    }

    Ok(())
}

async fn roll_back_written(
    granted_capabilities: &[CapabilitySpec],
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    epochs: FencingEpochs,
    written: &[StagedFileWrite],
) -> Vec<String> {
    let mut errors = Vec::new();
    for file in written.iter().rev() {
        let path = &file.path;
        if !authorize_fs_write(
            granted_capabilities,
            root_handle,
            path,
            file.original_bytes.len() as u64,
        ) {
            errors.push(format!(
                "restore of `{}` denied by write grant",
                path.as_str()
            ));
            continue;
        }
        let reason = match read_bytes_via_broker(
            granted_capabilities,
            ctx,
            root_handle,
            path,
            MAX_AST_FILE_BYTES,
            epochs,
            ReadMode::Rollback,
        )
        .await
        {
            Ok(BrokerBytesRead::Bytes(bytes)) if bytes == file.new_bytes => None,
            Ok(BrokerBytesRead::Bytes(_)) => Some("changed after ast_edit wrote it".to_owned()),
            Ok(BrokerBytesRead::Skipped(reason)) => Some(reason),
            Err(err) => Some(err.to_string()),
        };
        if let Some(reason) = reason {
            errors.push(format!("not restoring `{}`: {reason}", path.as_str()));
            continue;
        }
        if let Err(err) = ctx
            .host_caps
            .fs_write(HostFsWriteRequest {
                root_handle: root_handle.clone(),
                relative_path: path.clone(),
                content: file.original_bytes.clone(),
                create_parents: false,
                overwrite: true,
                lease_epoch: epochs.lease,
                policy_epoch: epochs.policy,
                capability_epoch: epochs.capability,
            })
            .await
        {
            errors.push(format!("failed to restore `{}`: {err}", path.as_str()));
        }
    }
    errors
}

fn map_commit_sdk_error(
    err: SdkError,
    path: &str,
    rolled_back: usize,
    rollback_errors: Vec<String>,
) -> CommitError {
    let suffix = format_rollback_suffix(rolled_back, &rollback_errors);
    match err {
        SdkError::CapabilityDenied(msg) => {
            CommitError::Security(SdkError::CapabilityDenied(format!("{msg}{suffix}")))
        }
        SdkError::StaleEpoch(msg) => {
            CommitError::Security(SdkError::StaleEpoch(format!("{msg}{suffix}")))
        }
        SdkError::Cancelled(msg) => {
            CommitError::Security(SdkError::Cancelled(format!("{msg}{suffix}")))
        }
        SdkError::TimedOut(msg) => {
            CommitError::Security(SdkError::TimedOut(format!("{msg}{suffix}")))
        }
        other => CommitError::WriteFailure {
            path: path.to_owned(),
            reason: other.to_string(),
            rolled_back,
            rollback_errors,
        },
    }
}

pub(crate) fn format_rollback_suffix(rolled_back: usize, rollback_errors: &[String]) -> String {
    if rollback_errors.is_empty() {
        if rolled_back > 0 {
            format!(" (rolled back {rolled_back} earlier file(s) cleanly)")
        } else {
            String::new()
        }
    } else {
        format!(
            " (attempted rollback of {rolled_back} file(s), encountered {} error(s): {})",
            rollback_errors.len(),
            rollback_errors.join("; ")
        )
    }
}

fn is_symlink_or_non_regular_error(err: &SdkError) -> bool {
    match err {
        SdkError::CapabilityDenied(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("symlink") || lower.contains("magiclink") || lower.contains("reparse")
        }
        SdkError::InvalidArgument(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("expected regular file") || lower.contains("not a regular file")
        }
        _ => false,
    }
}

fn looks_binary(bytes: &[u8]) -> bool {
    let probe = bytes
        .get(..bytes.len().min(BINARY_SNIFF_BYTES))
        .unwrap_or(bytes);
    probe.contains(&0)
}
