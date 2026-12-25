//! End-to-end behavior-named integration tests for `AstGrepTool` and `AstEditTool` over a real
//! `ConfinedFsCapBroker` and handle-confined `SafeDir` (`walk_confined`), testing dry-run diffs,
//! atomic multi-file rollback on conflict, symlink escape refusal, match/size bounds, stale
//! fencing epochs, and module manifest validation (`R13`, `B3`, `CS-37`, `CS-53`, `CS-84`).

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch, CapabilitySpec, ContentDigest,
    ContractSlot, LeaseEpoch, LogicalCallId, ModuleId, ModuleManifest, ModuleTransport,
    PolicyEpoch, PublisherId, ResourceHandleId, SessionId, ToolInvocation, TrustClass, TurnId,
};
use oms_platform_fs_safe::SafeDir;
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, HostFsGlobRequest, HostFsGlobResponse,
    HostFsGrepRequest, HostFsGrepResponse, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, HostFsRemoveRequest, HostFsRenameRequest,
    HostFsStatRequest, HostFsStatResponse, HostFsWriteRequest, HostFsWriteResponse,
    ProgressReporter, SdkError, Tool, ToolExecutionContext, default_handshake_info,
};
use oms_security_runtime::{BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence, LiveEpochs};
use oms_tool_ast::{
    AST_EDIT_TOOL_ID, AST_GREP_TOOL_ID, AstEditTool, AstGrepTool, MAX_AST_FILE_BYTES, MODULE_ID,
    MODULE_VERSION, PUBLISHER_ID, build_rpc_server, handshake_info, module_manifest_toml,
};
use oms_wire::WireLimits;
use serde_json::json;

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(1);

struct TempWorkspace {
    base: PathBuf,
    root: PathBuf,
    outside: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("oms-tool-ast-{tag}-{}-{seq}", std::process::id()));
        let root = base.join("workspace");
        let outside = base.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        Self {
            base,
            root,
            outside,
        }
    }

    fn write_file(&self, rel: &str, content: &str) {
        let target = self.root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(target, content).unwrap();
    }

    fn write_outside(&self, name: &str, content: &str) -> PathBuf {
        let target = self.outside.join(name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&target, content).unwrap();
        target
    }

    fn read_file(&self, rel: &str) -> String {
        fs::read_to_string(self.root.join(rel)).unwrap()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.base));
    }
}

fn build_broker(root: &Path, writable: bool, lease_epoch: u64) -> Arc<ConfinedFsCapBroker> {
    let fence = LiveEpochFence::new(LiveEpochs {
        lease_epoch: LeaseEpoch::new(lease_epoch),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
    });
    let handle = ResourceHandleId::new("workspace").unwrap();
    let mut brokered_root = BrokeredRoot::open_default(handle, root).unwrap();
    if writable {
        brokered_root = brokered_root.with_write_enabled(MAX_AST_FILE_BYTES);
    }
    let broker = ConfinedFsCapBroker::new(fence);
    broker.register_root(brokered_root);
    Arc::new(broker)
}

fn make_invocation(
    tool_id: &str,
    arguments_json: serde_json::Value,
    lease_epoch: u64,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(1),
        tool_id: tool_id.to_owned(),
        arguments_json,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: Some(AuthorizationBinding {
            module_digest: ArtifactDigest::sha256_of(b"oms-tool-ast"),
            tool_id: tool_id.to_owned(),
            finalized_op_digest: ContentDigest::sha256_of(b"op"),
            resolved_resource_ids: vec![ResourceHandleId::new("workspace").unwrap()],
            logical_call_id: LogicalCallId::new(1),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            lease_epoch: LeaseEpoch::new(lease_epoch),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }),
        granted_capabilities: Vec::new(),
    }
}

fn make_ctx(proxy: Arc<dyn HostCapProxy>) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: proxy,
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

/// Wrapping `HostCapProxy` that injects either a concurrent file modification on disk or a hard
/// write error right after the first `fs_write` succeeds, proving atomic multi-file rollback.
struct FaultInjectingProxy {
    inner: Arc<ConfinedFsCapBroker>,
    writes_seen: AtomicUsize,
    mode: FaultMode,
}

enum FaultMode {
    MutateFileOnSecondWrite {
        target_disk_path: PathBuf,
        mutated_content: String,
    },
    FailSecondWrite,
}

#[async_trait]
impl HostCapProxy for FaultInjectingProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.inner.fs_read(req).await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.inner.fs_list(req).await
    }

    async fn fs_write(&self, req: HostFsWriteRequest) -> Result<HostFsWriteResponse, SdkError> {
        let count = self.writes_seen.fetch_add(1, Ordering::SeqCst);
        match &self.mode {
            FaultMode::MutateFileOnSecondWrite {
                target_disk_path,
                mutated_content,
            } => {
                let res = self.inner.fs_write(req).await?;
                if count == 0 {
                    // Simulate another writer mutating the second file right after file #1 commits.
                    fs::write(target_disk_path, mutated_content).unwrap();
                }
                Ok(res)
            }
            FaultMode::FailSecondWrite => {
                if count == 1 {
                    return Err(SdkError::Internal("simulated disk write fault".to_owned()));
                }
                self.inner.fs_write(req).await
            }
        }
    }

    async fn fs_remove(&self, req: HostFsRemoveRequest) -> Result<(), SdkError> {
        self.inner.fs_remove(req).await
    }

    async fn fs_rename(&self, req: HostFsRenameRequest) -> Result<(), SdkError> {
        self.inner.fs_rename(req).await
    }

    async fn fs_stat(&self, req: HostFsStatRequest) -> Result<HostFsStatResponse, SdkError> {
        self.inner.fs_stat(req).await
    }

    async fn fs_glob(&self, req: HostFsGlobRequest) -> Result<HostFsGlobResponse, SdkError> {
        self.inner.fs_glob(req).await
    }

    async fn fs_grep(&self, req: HostFsGrepRequest) -> Result<HostFsGrepResponse, SdkError> {
        self.inner.fs_grep(req).await
    }
}

#[test]
fn embedded_module_manifest_parses_and_rpc_server_exposes_both_tools() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
    manifest.check_host_compatibility().unwrap();
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(
        manifest.publisher_id,
        PublisherId::new(PUBLISHER_ID).unwrap()
    );
    assert_eq!(
        manifest.module_package_version,
        semver::Version::parse(MODULE_VERSION).unwrap()
    );
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);
    assert!(
        manifest.interfaces[0]
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsRead { .. }))
    );
    assert!(
        manifest.interfaces[0]
            .capabilities
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsWrite { .. }))
    );

    let limits = WireLimits::default();
    let info = handshake_info(&limits);
    let expected = default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        &limits,
    );
    assert_eq!(info.module_id, expected.module_id);
    assert_eq!(info.trust_class, expected.trust_class);

    let _server = build_rpc_server();
    assert_eq!(AstGrepTool::new().descriptor().tool_id, AST_GREP_TOOL_ID);
    assert_eq!(AstEditTool::new().descriptor().tool_id, AST_EDIT_TOOL_ID);
}

#[tokio::test]
async fn ast_grep_tool_brokered_and_confined_walk_returns_structured_positions_and_captures() {
    let ws = TempWorkspace::new("grep-structured");
    ws.write_file(".gitignore", "ignored/\n");
    ws.write_file(
        "src/lib.rs",
        "// old_api(ignored_comment)\nfn demo() {\n    old_api(first, second + 1);\n}\n",
    );
    ws.write_file(
        "src/app.ts",
        "const s = \"old_api(in_string)\";\nexport function run() {\n  old_api(x, y);\n}\n",
    );
    ws.write_file(
        "ignored/skip.rs",
        "fn skip() { old_api(should_not_match); }\n",
    );

    let broker = build_broker(&ws.root, false, 3);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();

    // Run both pure brokered mode AND direct `walk_confined` mode and confirm identical results.
    for tool in [
        AstGrepTool::new(),
        AstGrepTool::new().with_direct_confined_root(handle, safe_dir),
    ] {
        let output = tool
            .execute(
                make_invocation(
                    AST_GREP_TOOL_ID,
                    json!({
                        "pat": "old_api($$$ARGS)",
                        "path": "."
                    }),
                    3,
                ),
                make_ctx(broker.clone()),
            )
            .await
            .unwrap();

        assert!(!output.is_error);
        assert_eq!(output.details_json["match_count"], 2);
        assert_eq!(output.details_json["file_count"], 2);
        let matches = output.details_json["matches"].as_array().unwrap();
        assert_eq!(matches[0]["path"], "src/app.ts");
        assert_eq!(matches[0]["language"], "typescript");
        assert_eq!(matches[0]["start_line"], 3);
        assert_eq!(matches[0]["start_col"], 3);
        assert_eq!(matches[0]["captures"]["ARGS"], "x, y");

        assert_eq!(matches[1]["path"], "src/lib.rs");
        assert_eq!(matches[1]["language"], "rust");
        assert_eq!(matches[1]["start_line"], 3);
        assert_eq!(matches[1]["start_col"], 5);
        assert_eq!(matches[1]["captures"]["ARGS"], "first, second + 1");
    }

    drop(broker);
}

#[tokio::test]
async fn ast_grep_tool_enforces_pagination_and_per_file_match_bounds() {
    let ws = TempWorkspace::new("grep-bounds");
    ws.write_file(
        "src/many.rs",
        "fn f() {\n    hit(1);\n    hit(2);\n    hit(3);\n    hit(4);\n    hit(5);\n}\n",
    );

    let broker = build_broker(&ws.root, false, 1);
    let tool = AstGrepTool::new();

    // Page 1: limit=2, skip=0
    let page_one = tool
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "hit($VAL)",
                    "path": "src/many.rs",
                    "limit": 2,
                    "skip": 0
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert_eq!(page_one.details_json["match_count"], 2);
    assert_eq!(page_one.details_json["total_matches"], 5);
    assert_eq!(page_one.details_json["limit_reached"], true);
    assert_eq!(page_one.details_json["next_skip"], 2);
    assert_eq!(page_one.details_json["matches"][0]["captures"]["VAL"], "1");
    assert_eq!(page_one.details_json["matches"][1]["captures"]["VAL"], "2");

    // Page 2: skip=2, limit=2
    let page_two = tool
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "hit($VAL)",
                    "path": "src/many.rs",
                    "limit": 2,
                    "skip": 2
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert_eq!(page_two.details_json["match_count"], 2);
    assert_eq!(page_two.details_json["matches"][0]["captures"]["VAL"], "3");
    assert_eq!(page_two.details_json["matches"][1]["captures"]["VAL"], "4");

    // Per-file match cap limits total collected per file.
    let per_file_capped = tool
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "hit($VAL)",
                    "path": "src/many.rs",
                    "max_matches_per_file": 3
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert_eq!(per_file_capped.details_json["match_count"], 3);
    assert_eq!(per_file_capped.details_json["limit_reached"], true);

    drop(broker);
}

#[tokio::test]
async fn ast_edit_tool_dry_run_previews_unified_diffs_without_modifying_files() {
    let ws = TempWorkspace::new("edit-dry-run");
    let orig_rs = "fn main() {\n    old_call(1, 2);\n}\n";
    let orig_py = "def run():\n    old_call(a, b)\n";
    ws.write_file("src/main.rs", orig_rs);
    ws.write_file("src/run.py", orig_py);

    // Dry-run works even against a strictly read-only brokered root!
    let ro_broker = build_broker(&ws.root, false, 1);
    let tool = AstEditTool::new();

    let dry_args = json!({
        "ops": [{ "pat": "old_call($$$ARGS)", "out": "new_call($$$ARGS)" }],
        "path": "src",
        "dry_run": true
    });
    let caps = tool.invocation_capabilities(&dry_args).unwrap();
    assert!(
        caps.iter()
            .all(|cap| matches!(cap, CapabilitySpec::FsRead { .. })),
        "dry_run must request only FsRead capability"
    );

    let output = tool
        .execute(
            make_invocation(AST_EDIT_TOOL_ID, dry_args, 1),
            make_ctx(ro_broker.clone()),
        )
        .await
        .unwrap();

    assert!(!output.is_error);
    assert_eq!(output.details_json["applied"], false);
    assert_eq!(output.details_json["dry_run"], true);
    assert_eq!(output.details_json["files_touched"], 2);
    assert_eq!(output.details_json["total_replacements"], 2);

    let files = output.details_json["files"].as_array().unwrap();
    assert!(
        files[0]["diff"]
            .as_str()
            .unwrap()
            .contains("+    new_call(1, 2);")
    );
    assert!(
        files[1]["diff"]
            .as_str()
            .unwrap()
            .contains("+    new_call(a, b)")
    );

    // Disk contents remain untouched.
    assert_eq!(ws.read_file("src/main.rs"), orig_rs);
    assert_eq!(ws.read_file("src/run.py"), orig_py);

    drop(ro_broker);
}

#[tokio::test]
async fn ast_edit_tool_apply_commits_multi_file_rewrites_atomically() {
    let ws = TempWorkspace::new("edit-apply");
    ws.write_file(
        "src/alpha.ts",
        "// oldApi(comment)\nexport const a = oldApi(1, 2);\nexport const ok = check(x, y);\n",
    );
    ws.write_file(
        "src/beta.ts",
        "const msg = \"oldApi(literal)\";\nexport const b = oldApi(foo(3, 4));\n",
    );

    let broker = build_broker(&ws.root, true, 2);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let tool = AstEditTool::new()
        .with_direct_confined_root(ResourceHandleId::new("workspace").unwrap(), safe_dir);

    let output = tool
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [
                        { "pat": "oldApi($$$ARGS)", "out": "newApi($$$ARGS)" },
                        { "pat": "check($FIRST, $SECOND)", "out": "verify($SECOND, $FIRST)" }
                    ],
                    "paths": ["src"],
                    "dry_run": false
                }),
                2,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();

    assert!(!output.is_error);
    assert_eq!(output.details_json["applied"], true);
    assert_eq!(output.details_json["files_touched"], 2);
    assert_eq!(output.details_json["total_replacements"], 3);

    assert_eq!(
        ws.read_file("src/alpha.ts"),
        "// oldApi(comment)\nexport const a = newApi(1, 2);\nexport const ok = verify(y, x);\n"
    );
    assert_eq!(
        ws.read_file("src/beta.ts"),
        "const msg = \"oldApi(literal)\";\nexport const b = newApi(foo(3, 4));\n"
    );

    drop(broker);
}

#[tokio::test]
async fn ast_edit_tool_rolls_back_earlier_files_on_concurrent_modification_conflict() {
    let ws = TempWorkspace::new("edit-rollback-conflict");
    let orig_a = "fn a() { old_fn(1); }\n";
    let orig_b = "fn b() { old_fn(2); }\n";
    let concurrent_b = "fn b() { concurrently_changed(99); }\n";
    ws.write_file("src/a.rs", orig_a);
    ws.write_file("src/b.rs", orig_b);

    let inner_broker = build_broker(&ws.root, true, 1);
    let proxy = Arc::new(FaultInjectingProxy {
        inner: inner_broker.clone(),
        writes_seen: AtomicUsize::new(0),
        mode: FaultMode::MutateFileOnSecondWrite {
            target_disk_path: ws.root.join("src/b.rs"),
            mutated_content: concurrent_b.to_owned(),
        },
    });

    let tool = AstEditTool::new();
    let output = tool
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                    "path": "src",
                    "dry_run": false
                }),
                1,
            ),
            make_ctx(proxy),
        )
        .await
        .unwrap();

    assert!(output.is_error);
    assert_eq!(output.details_json["applied"], false);
    assert_eq!(output.details_json["conflict"], true);
    assert_eq!(output.details_json["conflict_path"], "src/b.rs");
    assert_eq!(output.details_json["rolled_back_files"], 1);
    assert_eq!(
        output.details_json["rollback_errors"].as_array().unwrap(),
        &Vec::<serde_json::Value>::new()
    );

    // File A MUST be rolled back byte-for-byte to its original content!
    assert_eq!(ws.read_file("src/a.rs"), orig_a);
    // File B preserves the concurrent writer's content (never clobbered!).
    assert_eq!(ws.read_file("src/b.rs"), concurrent_b);

    drop(inner_broker);
}

#[tokio::test]
async fn ast_edit_tool_rolls_back_earlier_files_on_write_failure() {
    let ws = TempWorkspace::new("edit-rollback-write-fail");
    let orig_a = "fn a() { old_fn(1); }\n";
    let orig_b = "fn b() { old_fn(2); }\n";
    ws.write_file("src/a.rs", orig_a);
    ws.write_file("src/b.rs", orig_b);

    let inner_broker = build_broker(&ws.root, true, 1);
    let proxy = Arc::new(FaultInjectingProxy {
        inner: inner_broker.clone(),
        writes_seen: AtomicUsize::new(0),
        mode: FaultMode::FailSecondWrite,
    });

    let output = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                    "path": "src",
                    "dry_run": false
                }),
                1,
            ),
            make_ctx(proxy),
        )
        .await
        .unwrap();

    assert!(output.is_error);
    assert_eq!(output.details_json["applied"], false);
    assert_eq!(output.details_json["rolled_back_files"], 1);
    assert_eq!(ws.read_file("src/a.rs"), orig_a);
    assert_eq!(ws.read_file("src/b.rs"), orig_b);

    drop(inner_broker);
}

#[tokio::test]
async fn confined_walk_and_direct_target_refuse_symlink_escapes_and_path_traversal() {
    let ws = TempWorkspace::new("symlink-escape");
    ws.write_file("src/safe.rs", "fn ok() { target_call(safe_arg); }\n");
    let secret_file = ws.write_outside("secret.rs", "fn leaked() { target_call(SECRET_TOKEN); }\n");

    let broker = build_broker(&ws.root, true, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();
    let grep_confined =
        AstGrepTool::new().with_direct_confined_root(handle.clone(), safe_dir.clone());
    let edit_confined = AstEditTool::new().with_direct_confined_root(handle, safe_dir);

    // Cross-platform lexical traversal refusal.
    for malicious in [
        "../outside/secret.rs",
        "/etc/passwd",
        "src\\safe.rs",
        "src/bad\0.rs",
    ] {
        let grep_err = grep_confined
            .execute(
                make_invocation(
                    AST_GREP_TOOL_ID,
                    json!({ "pat": "target_call($X)", "path": malicious }),
                    1,
                ),
                make_ctx(broker.clone()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                grep_err,
                SdkError::InvalidArgument(_)
                    | SdkError::CapabilityDenied(_)
                    | SdkError::Contract(_)
            ),
            "expected traversal refusal for `{malicious}`, got {grep_err:?}"
        );

        let edit_err = edit_confined
            .execute(
                make_invocation(
                    AST_EDIT_TOOL_ID,
                    json!({
                        "ops": [{ "pat": "target_call($X)", "out": "pwned($X)" }],
                        "path": malicious
                    }),
                    1,
                ),
                make_ctx(broker.clone()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                edit_err,
                SdkError::InvalidArgument(_)
                    | SdkError::CapabilityDenied(_)
                    | SdkError::Contract(_)
            ),
            "expected edit traversal refusal for `{malicious}`, got {edit_err:?}"
        );
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&secret_file, ws.root.join("src/escape_file.rs")).unwrap();
        std::os::unix::fs::symlink(&ws.outside, ws.root.join("src/escape_dir")).unwrap();

        // Directory walk in BOTH brokered and direct `walk_confined` modes must NEVER follow symlinks.
        for tool in [AstGrepTool::new(), grep_confined.clone()] {
            let walk_out = tool
                .execute(
                    make_invocation(
                        AST_GREP_TOOL_ID,
                        json!({ "pat": "target_call($X)", "path": "." }),
                        1,
                    ),
                    make_ctx(broker.clone()),
                )
                .await
                .unwrap();
            assert_eq!(walk_out.details_json["match_count"], 1);
            assert_eq!(walk_out.details_json["matches"][0]["path"], "src/safe.rs");
            assert!(
                !walk_out.details_json.to_string().contains("SECRET_TOKEN"),
                "symlink target content must never leak during walk"
            );
        }

        // Direct targeting of symlink file or symlink dir MUST fail closed with CapabilityDenied
        // in BOTH pure brokered mode and direct `walk_confined` mode.
        for symlink_target in ["src/escape_file.rs", "src/escape_dir"] {
            for grep_tool in [AstGrepTool::new(), grep_confined.clone()] {
                let grep_err = grep_tool
                    .execute(
                        make_invocation(
                            AST_GREP_TOOL_ID,
                            json!({ "pat": "target_call($X)", "path": symlink_target }),
                            1,
                        ),
                        make_ctx(broker.clone()),
                    )
                    .await
                    .unwrap_err();
                assert!(
                    matches!(grep_err, SdkError::CapabilityDenied(_)),
                    "expected CapabilityDenied for symlink `{symlink_target}`, got {grep_err:?}"
                );
            }

            for edit_tool in [AstEditTool::new(), edit_confined.clone()] {
                let edit_err = edit_tool
                    .execute(
                        make_invocation(
                            AST_EDIT_TOOL_ID,
                            json!({
                                "ops": [{ "pat": "target_call($X)", "out": "pwned($X)" }],
                                "path": symlink_target
                            }),
                            1,
                        ),
                        make_ctx(broker.clone()),
                    )
                    .await
                    .unwrap_err();
                assert!(
                    matches!(edit_err, SdkError::CapabilityDenied(_)),
                    "expected CapabilityDenied for symlink edit `{symlink_target}`, got {edit_err:?}"
                );
            }
        }

        // Outside secret file must remain completely untouched.
        assert_eq!(
            fs::read_to_string(&secret_file).unwrap(),
            "fn leaked() { target_call(SECRET_TOKEN); }\n"
        );
    }

    drop(edit_confined);
    drop(grep_confined);
    drop(broker);
}

#[tokio::test]
async fn oversized_file_is_skipped_and_stale_epoch_fails_closed() {
    let ws = TempWorkspace::new("bounds-and-epoch");
    ws.write_file("src/small.rs", "fn ok() { ping(1); }\n");

    let oversized_body = format!(
        "fn big() {{ ping(99); }}\n{}",
        " ".repeat(MAX_AST_FILE_BYTES + 64)
    );
    ws.write_file("src/huge.rs", &oversized_body);

    let broker = build_broker(&ws.root, true, 7);
    let grep_tool = AstGrepTool::new();

    let output = grep_tool
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "ping($X)", "path": "src" }),
                7,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert_eq!(output.details_json["match_count"], 1);
    assert_eq!(output.details_json["matches"][0]["path"], "src/small.rs");

    // Stale lease_epoch MUST fail closed with SdkError::StaleEpoch on both tools.
    let stale_grep = grep_tool
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "ping($X)", "path": "src" }),
                6,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_grep, SdkError::StaleEpoch(_)));

    let stale_edit = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "ping($X)", "out": "pong($X)" }],
                    "path": "src"
                }),
                6,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_edit, SdkError::StaleEpoch(_)));

    drop(broker);
}

#[tokio::test]
async fn ast_edit_lang_override_rewrites_ambiguous_header_files_as_cpp() {
    let ws = TempWorkspace::new("cpp-header");
    ws.write_file(
        "include/api.h",
        "namespace demo {\nvoid run() { demo::old_call(a, b); }\n}\n",
    );

    let broker = build_broker(&ws.root, true, 1);
    let output = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "demo::old_call($A, $B);", "out": "demo::new_call($B, $A);" }],
                    "path": "include",
                    "lang": "cpp"
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();

    assert!(!output.is_error);
    assert_eq!(output.details_json["applied"], true);
    assert_eq!(output.details_json["files_touched"], 1);
    assert_eq!(
        ws.read_file("include/api.h"),
        "namespace demo {\nvoid run() { demo::new_call(b, a); }\n}\n"
    );

    drop(broker);
}

/// Minimal `HostCapProxy` exposing only `fs_read` and `fs_list` (leaving `fs_stat` and `fs_glob`
/// at their default fail-closed `CapabilityDenied` implementations).
struct ReadListOnlyProxy {
    inner: Arc<ConfinedFsCapBroker>,
}

#[async_trait]
impl HostCapProxy for ReadListOnlyProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.inner.fs_read(req).await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.inner.fs_list(req).await
    }
}

#[tokio::test]
async fn minimal_read_list_proxy_falls_back_cleanly_and_glob_exclusions_filter_results() {
    let ws = TempWorkspace::new("bfs-and-glob");
    ws.write_file("src/keep.rs", "fn keep() { probe(1); }\n");
    ws.write_file("src/excluded/skip.rs", "fn skip() { probe(2); }\n");
    ws.write_file("src/other.py", "probe(3)\n");

    let broker = build_broker(&ws.root, false, 1);
    let minimal_proxy: Arc<dyn HostCapProxy> = Arc::new(ReadListOnlyProxy {
        inner: broker.clone(),
    });
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();

    // Test both pure BFS `fs_list` fallback and `with_confined_root` fallback.
    for tool in [
        AstGrepTool::new(),
        AstGrepTool::new().with_confined_root(handle, safe_dir),
    ] {
        let out = tool
            .execute(
                make_invocation(
                    AST_GREP_TOOL_ID,
                    json!({
                        "pat": "probe($X)",
                        "path": ".",
                        "glob": "**/*.rs;!**/excluded/**"
                    }),
                    1,
                ),
                make_ctx(minimal_proxy.clone()),
            )
            .await
            .unwrap();
        assert_eq!(out.details_json["match_count"], 1);
        assert_eq!(out.details_json["matches"][0]["path"], "src/keep.rs");
    }

    drop(minimal_proxy);
    drop(broker);
}

#[tokio::test]
async fn ast_edit_parse_error_policy_skips_or_aborts_whole_batch_without_writes() {
    let ws = TempWorkspace::new("parse-error-policy");
    let orig_good = "fn good() { old_fn(1); }\n";
    let orig_broken = "fn broken( { old_fn(2); }\n";
    ws.write_file("src/good.rs", orig_good);
    ws.write_file("src/broken.rs", orig_broken);

    let broker = build_broker(&ws.root, true, 1);

    // 1. `fail_on_parse_error: true` aborts the entire batch before touching `src/good.rs`.
    let strict_out = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                    "path": "src",
                    "fail_on_parse_error": true
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(strict_out.is_error);
    assert_eq!(strict_out.details_json["applied"], false);
    assert_eq!(ws.read_file("src/good.rs"), orig_good);
    assert_eq!(ws.read_file("src/broken.rs"), orig_broken);

    // 2. Default `fail_on_parse_error: false` skips the broken file with a warning and updates
    //    only the syntactically valid file.
    let lenient_out = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                    "path": "src"
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!lenient_out.is_error);
    assert_eq!(lenient_out.details_json["applied"], true);
    assert_eq!(lenient_out.details_json["files_touched"], 1);
    assert_ne!(
        lenient_out.details_json["warnings"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(ws.read_file("src/good.rs"), "fn good() { new_fn(1); }\n");
    assert_eq!(ws.read_file("src/broken.rs"), orig_broken);

    drop(broker);
}

#[tokio::test]
async fn ast_edit_apply_refuses_read_only_root_fail_closed() {
    let ws = TempWorkspace::new("edit-readonly");
    let orig = "fn main() { old_fn(1); }\n";
    ws.write_file("src/main.rs", orig);

    let ro_broker = build_broker(&ws.root, false, 1);
    let err = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                    "path": "src/main.rs",
                    "dry_run": false
                }),
                1,
            ),
            make_ctx(ro_broker.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(ws.read_file("src/main.rs"), orig);

    drop(ro_broker);
}
