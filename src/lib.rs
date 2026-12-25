//! `oms-tool-ast` — Pure-Rust, zero-unsafe structural AST search (`ast_grep`) and rewrite
//! (`ast_edit`) tools for OMS v2 (`P1-23`, RFC-0001 §4.3–§4.4 Slot 3, R13).
//!
//! # Security Architecture
//! - `#![forbid(unsafe_code)]` (`CS-15`, `CS-64`), zero C FFI, pure Rust.
//! - Zero ambient `std::fs` workspace I/O: all reads, listings, and atomic writes flow through
//!   [`oms_sdk::HostCapProxy`] with live fencing epochs (`lease_epoch`, `policy_epoch`,
//!   `capability_epoch`), optionally combined with handle-confined
//!   [`oms_platform_fs_safe::walk_confined`] (`follow_symlinks: false`, symlink escape refusal).
//! - Explicit bounds on file bytes, token count, delimiter nesting depth, matcher backtracking
//!   steps, files scanned, per-file match caps, and output size (`CS-37`).
//! - Two-phase transactional multi-file commits with optimistic concurrency checks and
//!   reverse-order rollback on conflict.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod edit_tool;
mod error;
mod glob_filter;
mod grep_tool;
mod language;
mod lexer;
mod line_index;
mod matcher;
mod pattern;
mod rewrite;
mod tree;
mod workspace;

use std::sync::Arc;

pub use edit_tool::{
    AST_EDIT_TOOL_ID, AstEditTool, DEFAULT_MAX_EDIT_FILES, DEFAULT_MAX_REPLACEMENTS,
    MAX_AST_EDIT_OUTPUT_BYTES, MAX_EDIT_FILES_CAP, MAX_EDIT_SNIPPET_BYTES, MAX_REPLACEMENTS_CAP,
    MAX_REWRITE_OPS, MAX_STAGED_EDIT_BYTES,
};
pub use error::AstError;
pub use glob_filter::{GlobFilterSet, MAX_GLOB_PATTERN_BYTES, MAX_GLOB_PATTERNS_COUNT};
pub use grep_tool::{
    AST_GREP_TOOL_ID, AstGrepTool, DEFAULT_AST_GREP_LIMIT, DEFAULT_PER_FILE_MATCH_CAP,
    MAX_AST_GREP_LIMIT, MAX_AST_GREP_OUTPUT_BYTES, MAX_MATCH_TEXT_BYTES, MAX_PER_FILE_MATCH_CAP,
};
pub use language::{Language, SUPPORTED_LANGUAGES_LIST};
pub use lexer::{DelimKind, MAX_TOKENS_PER_FILE, MAX_TOKENS_PER_PATTERN, Token, TokenKind};
pub use line_index::{ByteSpan, LineIndex, SourcePos, SourceSpan};
pub use matcher::{
    AstMatch, MAX_MATCH_STEPS_PER_FILE, MAX_MATERIALIZED_MATCH_BYTES, SourceSearchReport,
    find_in_source,
};
use oms_contracts::{ContractSlot, ResourceHandleId, TrustClass};
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use pattern::{
    CompiledPattern, MAX_METAVAR_NAME_LEN, MAX_PATTERN_BYTES, MAX_REPLACEMENT_BYTES, MetaVarName,
    ReplacementTemplate,
};
pub use rewrite::{
    Replacement, RewriteOptions, RewriteRule, RewriteSourceReport, rewrite_source, unified_diff,
};
pub use tree::{MAX_NESTING_DEPTH, ParsedTree, TokenNode, parse_source_tree};
pub use workspace::{MAX_AST_FILE_BYTES, MAX_FILES_SCANNED, MAX_SCOPE_PATHS};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-ast";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-ast`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default root handle advertised in tool descriptors and used when callers omit `root_handle`.
pub const DEFAULT_ROOT_HANDLE: &str = "workspace";

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-ast`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting both `ast_grep` and `ast_edit`.
pub fn build_rpc_server() -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(AstGrepTool::new()))
        .with_tool(Arc::new(AstEditTool::new()))
}

#[expect(
    clippy::expect_used,
    reason = "DEFAULT_ROOT_HANDLE is a compile-time validated constant handle identifier"
)]
pub(crate) fn default_root_handle() -> ResourceHandleId {
    ResourceHandleId::new(DEFAULT_ROOT_HANDLE).expect("static default root handle must be valid")
}

pub(crate) fn resolve_root_handle(raw: Option<String>) -> Result<ResourceHandleId, SdkError> {
    match raw {
        Some(handle) => Ok(ResourceHandleId::new(handle)?),
        None => Ok(default_root_handle()),
    }
}
