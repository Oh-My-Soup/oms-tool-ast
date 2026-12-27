# oms-tool-ast

Opt-in, pure-Rust (`#![forbid(unsafe_code)]`) structural AST code search (`ast_grep`) and rewrite (`ast_edit`) tools for [OMS](https://github.com/Oh-My-Soup/oms-next).

Zero C FFI and zero `unsafe`: language-aware tokenization and balanced-delimiter structural trees work out of the box across Linux, macOS, and Windows (x64 & ARM64).

## Tools

### `ast_grep` (`AstGrepTool`)
- **Language-Aware Structural Matching**: Supports Rust, TypeScript, JavaScript, Python, Go, C, C++, Java, JSON/JSONC, and TOML. Ignores comments (`//`, `/* ... */` including nested Rust block comments, `#`) and string literal interiors (raw strings, triple-quoted strings, JS template literals, C++ raw strings, Java text blocks, Go backtick strings), while preserving balanced `()`, `[]`, and `{}` nesting.
- **Metavariables**:
  - `$NAME` — matches a single structural node/expression and captures it under `NAME` (repeated `$A == $A` or `$A && $A()` enforces structural identity).
  - `$_` — matches a single structural node without binding.
  - `$$$NAME` — matches zero or more nodes/arguments and captures them under `NAME`.
  - `$$$` — matches zero or more nodes without binding.
- **Structured Output & Bounds (`CS-37`)**: Returns deterministic file, 1-based line/column, byte span, snippet, and captured metavariables with `skip`/`limit` pagination, per-file caps, and hard output/file-size ceilings.

### `ast_edit` (`AstEditTool`)
- **Metavariable Template Substitution**: Rewrites matched spans by substituting `$NAME` and `$$$NAME` captures into `out` templates (or deleting matches with `out: ""`), rejecting unbound metavariables fail-closed.
- **`dry_run` Preview Diffs**: Set `dry_run: true` to compute compact unified diffs (`--- a/...`, `+++ b/...`) without modifying any file (and requiring only `FsRead` capability).
- **Multi-file writes with optimistic rollback**: Stages and validates edits before writing, rejecting overlaps unless `skip_overlaps: true`. On conflict or failure, checks earlier writes in reverse order and restores only files that still contain the tool’s output. Check `rollback_errors` for files that could not be restored. Each broker write is atomic, but the preceding content check is separate.

## RFC-0001 Security Model

- **`#![forbid(unsafe_code)]` (`CS-15`, `CS-64`)**: Zero `unsafe` code and zero native C parser dependencies.
- **Capability-Mediated Workspace Access (`R13`, `B3`)**: Never performs ambient `std::fs` workspace I/O. Every read, directory listing, and atomic write flows strictly through `oms_sdk::HostCapProxy` with live fencing epochs (`lease_epoch`, `policy_epoch`, `capability_epoch`), and optional local traversal runs strictly through `oms_platform_fs_safe::walk_confined` with `follow_symlinks: false`.
- **Fail-Closed Symlink & Traversal Refusal (`CS-34`)**: Rejects `..`, absolute paths, backslashes, NUL bytes, and symlink targets both during directory walks and on direct path targeting.
- **Bounded Resource Usage (`CS-37`)**: Hard limits on file bytes (`2 MiB`), rendered replacement & rewritten file bytes (`2 MiB`), cumulative staged edit memory (`32 MiB`), token counts (`250,000`), delimiter nesting depth (`256`), matcher backtracking steps (`200,000`), scanned files (`5,000`), rewrite ops (`64`), and rendered text + `details_json` output bytes (`256 KiB`).

## Development

Requires Rust `1.100.1` with `oms-contracts`, `oms-engine`, and `oms-platform` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
