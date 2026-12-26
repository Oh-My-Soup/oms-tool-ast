//! Error types for the pure-Rust structural AST engine and rewrite pipeline.

use thiserror::Error;

/// Domain error produced by structural lexing, parsing, pattern compilation, matching, or
/// rewriting.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AstError {
    /// Caller supplied an unknown language alias or uninferrable language.
    #[error("unsupported language `{language}` (supported: {supported})")]
    UnsupportedLanguage {
        /// Raw language alias or extension that failed lookup.
        language: String,
        /// Comma-separated list of canonical supported languages.
        supported: &'static str,
    },

    /// Pattern string is empty, oversized, syntactically malformed, or has invalid metavariables.
    #[error("invalid AST pattern: {reason}")]
    InvalidPattern {
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Replacement template references a metavariable not bound by its pattern or is malformed.
    #[error("invalid replacement template: {reason}")]
    InvalidTemplate {
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Source file exceeded bounded token, byte, or delimiter nesting limits (`CS-37`).
    #[error("structural limit exceeded: {reason}")]
    LimitExceeded {
        /// Which explicit bound was exceeded.
        reason: String,
    },

    /// Source file contained syntax/nesting errors (e.g., unbalanced delimiters) and the caller
    /// requested fail-on-parse-error semantics.
    #[error("parse error in `{path}`: {reason}")]
    ParseError {
        /// Relative path (or `<source>` for in-memory text).
        path: String,
        /// Description of the structural syntax error.
        reason: String,
    },

    /// Two or more rewrite matches in the same file overlap ambiguously.
    #[error(
        "overlapping replacements in `{path}` at bytes {first_start}..{first_end} and {second_start}..{second_end}"
    )]
    OverlappingEdits {
        /// Relative path (or `<source>` for in-memory text).
        path: String,
        /// Start byte offset of the earlier edit.
        first_start: usize,
        /// End byte offset of the earlier edit.
        first_end: usize,
        /// Start byte offset of the overlapping later edit.
        second_start: usize,
        /// End byte offset of the overlapping later edit.
        second_end: usize,
    },

    /// Target file changed on disk between staging and commit, triggering atomic rollback.
    #[error("concurrent modification conflict on `{path}`: {detail}")]
    CommitConflict {
        /// Relative path whose content diverged prior to write.
        path: String,
        /// Conflict and rollback status summary.
        detail: String,
    },
}
