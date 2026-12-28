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
    ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch, CapabilitySpec, ContentBlock,
    ContentDigest, ContractSlot, FsConstraints, LeaseEpoch, LogicalCallId, ModuleId,
    ModuleManifest, ModuleTransport, PolicyEpoch, PublisherId, RelativeResourcePath,
    ResourceHandleId, SessionId, ToolInvocation, TrustClass, TurnId,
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
    AST_EDIT_TOOL_ID, AST_GREP_TOOL_ID, AstEditTool, AstGrepTool, MAX_AST_EDIT_OUTPUT_BYTES,
    MAX_AST_FILE_BYTES, MAX_AST_GREP_OUTPUT_BYTES, MAX_EDIT_SNIPPET_BYTES, MAX_MATCH_TEXT_BYTES,
    MAX_NESTING_DEPTH, MODULE_ID, MODULE_VERSION, PUBLISHER_ID, build_rpc_server, handshake_info,
    module_manifest_toml,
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
    let root_handle = ResourceHandleId::new("workspace").unwrap();
    let mut granted_capabilities = vec![CapabilitySpec::FsRead {
        root_handle: root_handle.clone(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(u64::try_from(MAX_AST_FILE_BYTES).unwrap()),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    if tool_id == AST_EDIT_TOOL_ID {
        granted_capabilities.push(CapabilitySpec::FsWrite {
            root_handle: root_handle.clone(),
            subpath: None,
            max_write_bytes: Some(u64::try_from(MAX_AST_FILE_BYTES).unwrap()),
        });
    }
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
            resolved_resource_ids: vec![root_handle],
            logical_call_id: LogicalCallId::new(1),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            lease_epoch: LeaseEpoch::new(lease_epoch),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }),
        granted_capabilities,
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
    SaveThenFail {
        first: PathBuf,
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
            FaultMode::SaveThenFail { first } if count == 1 => {
                fs::write(first, "// saved by user\n").unwrap();
                Err(SdkError::Internal("simulated disk write fault".to_owned()))
            }
            FaultMode::SaveThenFail { .. } => self.inner.fs_write(req).await,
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
async fn ast_tools_reject_empty_capability_envelopes_before_filesystem_access() {
    let ws = TempWorkspace::new("empty-grants");
    ws.write_file("src/lib.rs", "fn demo() { old_call(); }\n");
    let broker = build_broker(&ws.root, true, 1);

    let mut grep_invocation = make_invocation(
        AST_GREP_TOOL_ID,
        json!({"pat": "old_call()", "path": "src/lib.rs"}),
        1,
    );
    grep_invocation.granted_capabilities.clear();
    let grep_error = AstGrepTool::new()
        .execute(grep_invocation, make_ctx(broker.clone()))
        .await
        .unwrap_err();
    assert!(matches!(grep_error, SdkError::CapabilityDenied(_)));

    let mut edit_invocation = make_invocation(
        AST_EDIT_TOOL_ID,
        json!({
            "path": "src/lib.rs",
            "ops": [{"pat": "old_call()", "out": "new_call()"}]
        }),
        1,
    );
    edit_invocation.granted_capabilities.clear();
    let edit_error = AstEditTool::new()
        .execute(edit_invocation, make_ctx(broker))
        .await
        .unwrap_err();
    assert!(matches!(edit_error, SdkError::CapabilityDenied(_)));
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
async fn exclusions_protect_generated_files_from_brokered_edits() {
    let ws = TempWorkspace::new("excluded-edits");
    ws.write_file("src/generated/api.rs", "old();");
    ws.write_file("src/lib/vendor/lib.rs", "old();");
    ws.write_file("src/lib.rs", "old();");
    let invocation = make_invocation(
        AST_EDIT_TOOL_ID,
        json!({
            "glob": "!**/generated",
            "exclude": ["src/*/vendor"],
            "ops": [{"pat": "old()", "out": "new()"}]
        }),
        1,
    );
    let output = AstEditTool::new()
        .execute(invocation, make_ctx(build_broker(&ws.root, true, 1)))
        .await
        .unwrap();
    assert!(!output.is_error);
    assert_eq!(ws.read_file("src/lib.rs"), "new();");
    assert_eq!(ws.read_file("src/generated/api.rs"), "old();");
    assert_eq!(ws.read_file("src/lib/vendor/lib.rs"), "old();");
}

#[tokio::test]
async fn anchored_exclusions_stay_root_relative_in_non_root_scopes() {
    let ws = TempWorkspace::new("anchored-excluded-edits");
    let broker = build_broker(&ws.root, true, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();

    for tool in [
        AstEditTool::new(),
        AstEditTool::new().with_direct_confined_root(handle.clone(), Arc::clone(&safe_dir)),
    ] {
        ws.write_file("src/generated/api.rs", "old();");
        ws.write_file("src/lib/vendor/lib.rs", "old();");
        ws.write_file("src/lib.rs", "old();");
        ws.write_file("generated/outside.rs", "old();");
        let invocation = make_invocation(
            AST_EDIT_TOOL_ID,
            json!({
                "path": "src",
                "exclude": ["/src/generated/", "lib/vendor/"],
                "ops": [{"pat": "old()", "out": "new()"}]
            }),
            1,
        );
        let output = tool
            .execute(invocation, make_ctx(broker.clone()))
            .await
            .unwrap();
        assert!(!output.is_error);
        assert_eq!(ws.read_file("src/lib.rs"), "new();");
        assert_eq!(ws.read_file("src/generated/api.rs"), "old();");
        assert_eq!(ws.read_file("src/lib/vendor/lib.rs"), "old();");
        assert_eq!(ws.read_file("generated/outside.rs"), "old();");
    }
}

#[tokio::test]
async fn anchored_includes_stay_root_relative_in_non_root_scopes() {
    let ws = TempWorkspace::new("anchored-included-edits");
    let broker = build_broker(&ws.root, true, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();

    for tool in [
        AstEditTool::new(),
        AstEditTool::new().with_direct_confined_root(handle.clone(), Arc::clone(&safe_dir)),
    ] {
        ws.write_file("src/lib.rs", "old();");
        ws.write_file("src/nested/lib.rs", "old();");
        let invocation = make_invocation(
            AST_EDIT_TOOL_ID,
            json!({
                "path": "src",
                "glob": "/src/*.rs",
                "ops": [{"pat": "old()", "out": "new()"}]
            }),
            1,
        );
        let output = tool
            .execute(invocation, make_ctx(broker.clone()))
            .await
            .unwrap();
        assert!(!output.is_error);
        assert_eq!(ws.read_file("src/lib.rs"), "new();");
        assert_eq!(ws.read_file("src/nested/lib.rs"), "old();");
    }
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
async fn rollback_preserves_user_save_after_first_write() {
    let ws = TempWorkspace::new("rollback-user-save");
    ws.write_file("src/a.rs", "old();");
    ws.write_file("src/b.rs", "old();");
    let proxy = Arc::new(FaultInjectingProxy {
        inner: build_broker(&ws.root, true, 1),
        writes_seen: AtomicUsize::new(0),
        mode: FaultMode::SaveThenFail {
            first: ws.root.join("src/a.rs"),
        },
    });
    let invocation = make_invocation(
        AST_EDIT_TOOL_ID,
        json!({"path": "src", "ops": [{"pat": "old()", "out": "new()"}]}),
        1,
    );
    let output = AstEditTool::new()
        .execute(invocation, make_ctx(proxy.clone()))
        .await
        .unwrap();
    assert!(output.is_error);
    assert_eq!(ws.read_file("src/a.rs"), "// saved by user\n");
    assert_eq!(ws.read_file("src/b.rs"), "old();");
    assert_eq!(proxy.writes_seen.load(Ordering::SeqCst), 2);
    assert_eq!(output.details_json["rolled_back_files"], 0);
    assert!(
        output.details_json["rollback_errors"][0]
            .as_str()
            .unwrap()
            .contains("src/a.rs")
    );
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
    }

    // Outside secret file must remain completely untouched across all platforms (including Windows).
    assert_eq!(
        fs::read_to_string(&secret_file).unwrap(),
        "fn leaked() { target_call(SECRET_TOKEN); }\n"
    );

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

#[tokio::test]
async fn multi_language_workspace_skips_incompatible_languages_for_rust_attributes_and_cpp_includes()
 {
    let ws = TempWorkspace::new("multi-lang-attrs");
    // `Cargo.toml` and `pyproject.toml` sort lexicographically before `src/*.rs` and `src/*.cpp`.
    ws.write_file(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    ws.write_file("pyproject.toml", "[project]\nname = \"helper\"\n");
    ws.write_file(
        "scripts/helper.py",
        "# comment\ndef check():\n    return 1\n",
    );
    ws.write_file(
        "src/lib.rs",
        "#[derive(Debug)]\nstruct Item;\n\n#[test]\nfn works() {}\n",
    );
    ws.write_file(
        "src/main.cpp",
        "#include <vector>\nint main() { return 0; }\n",
    );

    let broker = build_broker(&ws.root, true, 1);

    // Searching Rust `#[test]` without `lang` skips TOML/Python instead of aborting.
    let attr_grep = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "#[test]", "path": "." }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert_eq!(attr_grep.details_json["match_count"], 1);
    assert_eq!(attr_grep.details_json["matches"][0]["path"], "src/lib.rs");

    // Searching C++ `#include <$H>` without `lang` skips TOML/Python and matches `src/main.cpp`.
    let include_grep = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "#include <$H>", "path": "." }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert_eq!(include_grep.details_json["match_count"], 1);
    assert_eq!(
        include_grep.details_json["matches"][0]["path"],
        "src/main.cpp"
    );
    assert_eq!(
        include_grep.details_json["matches"][0]["captures"]["H"],
        "vector"
    );

    // Rewriting Rust `#[test]` without `lang` succeeds on `src/lib.rs` and leaves `Cargo.toml` intact.
    let attr_edit = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [
                        { "pat": "#[test]", "out": "#[tokio::test]" },
                        { "pat": "#include <$H>", "out": "#include \"$H\"" }
                    ],
                    "path": "."
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!attr_edit.is_error);
    assert_eq!(attr_edit.details_json["applied"], true);
    assert_eq!(attr_edit.details_json["files_touched"], 2);
    assert!(ws.read_file("src/lib.rs").contains("#[tokio::test]"));
    assert!(ws.read_file("src/main.cpp").contains("#include \"vector\""));

    // Explicit `lang: "toml"` MUST still fail closed on `#`-prefixed comment patterns.
    let explicit_toml_err = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "#[test]", "path": ".", "lang": "toml" }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(explicit_toml_err, SdkError::InvalidArgument(_)));

    // Unbound replacement template fails closed even when `lang` is omitted.
    let bad_template_err = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "#[derive($X)]", "out": "#[derive($Y)]" }],
                    "path": "."
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_template_err, SdkError::InvalidArgument(_)));

    drop(broker);
}

#[tokio::test]
async fn ast_edit_rejects_oversized_rewrites_and_bounds_staged_memory_and_json_output() {
    let ws = TempWorkspace::new("edit-bounds");
    // 1. Amplification rewrite pushing a valid file beyond `MAX_AST_FILE_BYTES` (2 MiB) fails
    //    closed in Phase 1 with zero disk writes.
    let amp_source = format!("fn huge() {{\n    {}\n}}\n", "let x = 1;\n".repeat(12_000));
    ws.write_file("amp/big.rs", &amp_source);
    let broker = build_broker(&ws.root, true, 1);

    let amp_out = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{
                        "pat": "fn huge() { $$$BODY }",
                        "out": format!("fn huge() {{ {} }}", "$$$BODY".repeat(40))
                    }],
                    "path": "amp/big.rs",
                    "dry_run": false
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(amp_out.is_error);
    assert_eq!(amp_out.details_json["applied"], false);
    assert_eq!(ws.read_file("amp/big.rs"), amp_source);

    // 2. Large dry-run output must bound BOTH text content AND `details_json["files"]` to
    //    `MAX_AST_EDIT_OUTPUT_BYTES` (256 KiB) and truncate huge `before`/`after` snippets.
    let big_body = "let item = compute_value(1, 2, 3);\n".repeat(400);
    for idx in 0..30 {
        ws.write_file(
            &format!("many/file_{idx:02}.rs"),
            &format!("fn run_{idx}() {{\n{big_body}}}\n"),
        );
    }
    let dry_out = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{
                        "pat": "fn $NAME() { $$$BODY }",
                        "out": "fn $NAME() { trace(); $$$BODY }"
                    }],
                    "path": "many",
                    "dry_run": true
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!dry_out.is_error);
    assert_eq!(dry_out.details_json["output_truncated"], true);
    let text_len = match dry_out.content_blocks.first() {
        Some(ContentBlock::Text { text }) => text.len(),
        other => panic!("expected text content block, got {other:?}"),
    };
    assert!(
        text_len <= MAX_AST_EDIT_OUTPUT_BYTES,
        "rendered edit text {text_len} exceeded cap {MAX_AST_EDIT_OUTPUT_BYTES}"
    );
    let files_json_bytes = serde_json::to_string(&dry_out.details_json["files"])
        .unwrap()
        .len();
    assert!(
        files_json_bytes <= MAX_AST_EDIT_OUTPUT_BYTES,
        "details_json[\"files\"] size {files_json_bytes} exceeded cap {MAX_AST_EDIT_OUTPUT_BYTES}"
    );
    if let Some(first_change) = dry_out.details_json["files"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|file| file["changes"].as_array())
        .and_then(|changes| changes.first())
    {
        assert!(
            first_change["before"].as_str().unwrap().len() <= MAX_EDIT_SNIPPET_BYTES + 4,
            "before snippet must be bounded"
        );
        assert!(
            first_change["after"].as_str().unwrap().len() <= MAX_EDIT_SNIPPET_BYTES + 4,
            "after snippet must be bounded"
        );
    }

    // 3. Cumulative staged memory cap stops staging across many ~1 MiB files before OOM.
    let one_mib_pad = " ".repeat(950 * 1024);
    for idx in 0..20 {
        ws.write_file(
            &format!("staged/f_{idx:02}.rs"),
            &format!("fn f() {{ old_fn({idx}); }}\n// {one_mib_pad}\n"),
        );
    }
    let staged_out = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                    "path": "staged",
                    "dry_run": true,
                    "max_files": 100
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!staged_out.is_error);
    assert_eq!(staged_out.details_json["limit_reached"], true);
    let touched = staged_out.details_json["files_touched"].as_u64().unwrap();
    assert!(
        touched > 0 && touched < 20,
        "expected cumulative staged budget to bound files_touched below 20, got {touched}"
    );
    assert!(
        staged_out.details_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warn| warn
                .as_str()
                .is_some_and(|text| text.contains("staged edit memory budget")))
    );

    drop(broker);
}

#[tokio::test]
async fn ast_grep_bounds_capture_values_and_details_json_to_output_byte_cap() {
    let ws = TempWorkspace::new("grep-json-cap");
    let huge_body = "let line = value_call(1, 2, 3);\n".repeat(400);
    for idx in 0..40 {
        ws.write_file(
            &format!("src/mod_{idx:02}.rs"),
            &format!("fn handler_{idx}() {{\n{huge_body}}}\n"),
        );
    }
    let broker = build_broker(&ws.root, false, 1);

    let out = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "fn $NAME() { $$$BODY }",
                    "path": "src",
                    "limit": 100
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!out.is_error);
    assert_eq!(out.details_json["output_truncated"], true);
    assert_eq!(out.details_json["limit_reached"], true);

    let text_len = match out.content_blocks.first() {
        Some(ContentBlock::Text { text }) => text.len(),
        other => panic!("expected text content block, got {other:?}"),
    };
    assert!(
        text_len <= MAX_AST_GREP_OUTPUT_BYTES,
        "rendered grep text {text_len} exceeded cap {MAX_AST_GREP_OUTPUT_BYTES}"
    );
    let matches_json_bytes = serde_json::to_string(&out.details_json["matches"])
        .unwrap()
        .len();
    assert!(
        matches_json_bytes <= MAX_AST_GREP_OUTPUT_BYTES,
        "details_json[\"matches\"] size {matches_json_bytes} exceeded cap {MAX_AST_GREP_OUTPUT_BYTES}"
    );
    for item in out.details_json["matches"].as_array().unwrap() {
        let body_cap = item["captures"]["BODY"].as_str().unwrap();
        assert!(
            body_cap.len() <= MAX_MATCH_TEXT_BYTES + 4,
            "capture BODY length {} exceeded MAX_MATCH_TEXT_BYTES",
            body_cap.len()
        );
    }

    drop(broker);
}

#[test]
fn ast_edit_invocation_capabilities_attenuates_single_scope_subpath() {
    let tool = AstEditTool::new();
    let expected_sub = RelativeResourcePath::parse("src/lib.rs").unwrap();

    let single_apply_caps = tool
        .invocation_capabilities(&json!({
            "ops": [{ "pat": "old()", "out": "new()" }],
            "path": "src/lib.rs",
            "dry_run": false
        }))
        .unwrap();
    assert_eq!(single_apply_caps.len(), 2);
    assert!(matches!(
        &single_apply_caps[0],
        CapabilitySpec::FsRead { subpath: Some(path), .. } if path == &expected_sub
    ));
    assert!(matches!(
        &single_apply_caps[1],
        CapabilitySpec::FsWrite { subpath: Some(path), .. } if path == &expected_sub
    ));

    let single_dry_caps = tool
        .invocation_capabilities(&json!({
            "ops": [{ "pat": "old()", "out": "new()" }],
            "paths": ["src/lib.rs"],
            "dry_run": true
        }))
        .unwrap();
    assert_eq!(single_dry_caps.len(), 1);
    assert!(matches!(
        &single_dry_caps[0],
        CapabilitySpec::FsRead { subpath: Some(path), .. } if path == &expected_sub
    ));

    let multi_caps = tool
        .invocation_capabilities(&json!({
            "ops": [{ "pat": "old()", "out": "new()" }],
            "paths": ["src/a.rs", "src/b.rs"],
            "dry_run": false
        }))
        .unwrap();
    assert_eq!(multi_caps.len(), 2);
    assert!(matches!(
        &multi_caps[0],
        CapabilitySpec::FsRead { subpath: None, .. }
    ));
    assert!(matches!(
        &multi_caps[1],
        CapabilitySpec::FsWrite { subpath: None, .. }
    ));
}

#[tokio::test]
async fn brokered_only_respect_gitignore_false_fails_closed_while_confined_root_allows_it() {
    let ws = TempWorkspace::new("gitignore-policy");
    ws.write_file(".gitignore", "ignored/\n");
    ws.write_file("src/visible.rs", "fn a() { probe(1); }\n");
    ws.write_file("ignored/hidden_hit.rs", "fn b() { probe(2); }\n");

    let broker = build_broker(&ws.root, true, 1);

    // Brokered-only `ast_grep` and `ast_edit` MUST fail closed on `respect_gitignore: false`.
    let grep_err = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "probe($X)",
                    "path": ".",
                    "respect_gitignore": false
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(grep_err, SdkError::InvalidArgument(_)));

    let edit_err = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "probe($X)", "out": "done($X)" }],
                    "path": ".",
                    "respect_gitignore": false,
                    "dry_run": true
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(edit_err, SdkError::InvalidArgument(_)));

    // Registered direct confined root supports `respect_gitignore: false` and sees ignored files.
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();
    let confined_out = AstGrepTool::new()
        .with_direct_confined_root(handle, safe_dir)
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "probe($X)",
                    "path": ".",
                    "respect_gitignore": false
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert_eq!(confined_out.details_json["match_count"], 2);

    drop(broker);
}

#[cfg(unix)]
#[tokio::test]
async fn broker_list_bfs_skips_non_explicit_symlinks_without_aborting_walk() {
    let ws = TempWorkspace::new("bfs-symlink-skip");
    ws.write_file("src/safe.rs", "fn ok() { probe(safe_arg); }\n");
    let secret = ws.write_outside("secret.rs", "fn leak() { probe(SECRET_BFS); }\n");
    std::os::unix::fs::symlink(&secret, ws.root.join("src/escape_file.rs")).unwrap();
    std::os::unix::fs::symlink(&ws.outside, ws.root.join("src/escape_dir.rs")).unwrap();

    let broker = build_broker(&ws.root, false, 1);
    let minimal_proxy: Arc<dyn HostCapProxy> = Arc::new(ReadListOnlyProxy {
        inner: broker.clone(),
    });

    // Directory walk over `ReadListOnlyProxy` (BFS `fs_list` fallback) must skip symlinks cleanly.
    let walk_out = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "probe($X)", "path": "." }),
                1,
            ),
            make_ctx(minimal_proxy.clone()),
        )
        .await
        .unwrap();
    assert_eq!(walk_out.details_json["match_count"], 1);
    assert_eq!(walk_out.details_json["matches"][0]["path"], "src/safe.rs");
    assert!(!walk_out.details_json.to_string().contains("SECRET_BFS"));

    // Explicit symlink targeting on the same proxy must STILL fail closed with CapabilityDenied.
    let direct_err = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "probe($X)", "path": "src/escape_file.rs" }),
                1,
            ),
            make_ctx(minimal_proxy.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(direct_err, SdkError::CapabilityDenied(_)));

    drop(minimal_proxy);
    drop(broker);
}

/// Proxy that records every `fs_list` path and plants a concurrent nested directory on the first
/// listing of `src`, proving `walk_confined_authorized` re-authorizes concurrently created
/// ancestor directories via `collect_ancestor_dirs`.
struct ConcurrentDirPlantingProxy {
    inner: Arc<ConfinedFsCapBroker>,
    root_disk_path: PathBuf,
    planted: std::sync::atomic::AtomicBool,
    listed_paths: std::sync::Mutex<Vec<String>>,
}

#[async_trait]
impl HostCapProxy for ConcurrentDirPlantingProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.inner.fs_read(req).await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        let rel = req.relative_path.as_str().to_owned();
        self.listed_paths.lock().unwrap().push(rel.clone());
        let resp = self.inner.fs_list(req).await?;
        if rel == "src/existing" && !self.planted.swap(true, Ordering::SeqCst) {
            let nested = self.root_disk_path.join("src/raced/deep");
            fs::create_dir_all(&nested).unwrap();
            fs::write(nested.join("late.rs"), "fn late() { hit(9); }\n").unwrap();
        }
        Ok(resp)
    }

    async fn fs_stat(&self, req: HostFsStatRequest) -> Result<HostFsStatResponse, SdkError> {
        self.inner.fs_stat(req).await
    }

    async fn fs_glob(&self, req: HostFsGlobRequest) -> Result<HostFsGlobResponse, SdkError> {
        self.inner.fs_glob(req).await
    }
}

#[tokio::test]
async fn confined_dir_single_file_grant_and_concurrent_ancestor_authorization() {
    let ws = TempWorkspace::new("confined-grants-and-ancestors");
    ws.write_file("src/lib.rs", "fn main() { hit(1); }\n");
    ws.write_file("src/other.rs", "fn other() { hit(2); }\n");
    ws.write_file("src/existing/inner.rs", "fn inner() { hit(3); }\n");

    let broker = build_broker(&ws.root, false, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();
    let confined_grep = AstGrepTool::new().with_direct_confined_root(handle.clone(), safe_dir);

    // 1. Single-file `FsRead` grant (`allow_list_dir: false`, `allow_subdirectories: false`)
    //    must allow `path: "src/lib.rs"` while denying directory `"src"` and sibling `"src/other.rs"`.
    let single_file_grant = vec![CapabilitySpec::FsRead {
        root_handle: handle,
        subpath: Some(RelativeResourcePath::parse("src/lib.rs").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
            allow_list_dir: false,
            allow_subdirectories: false,
            allowed_extensions: Vec::new(),
        },
    }];

    let mut allowed_inv = make_invocation(
        AST_GREP_TOOL_ID,
        json!({ "pat": "hit($X)", "path": "src/lib.rs" }),
        1,
    );
    allowed_inv
        .granted_capabilities
        .clone_from(&single_file_grant);
    let allowed_out = confined_grep
        .execute(allowed_inv, make_ctx(broker.clone()))
        .await
        .unwrap();
    assert_eq!(allowed_out.details_json["match_count"], 1);
    assert_eq!(allowed_out.details_json["matches"][0]["path"], "src/lib.rs");

    for denied_target in ["src", "src/other.rs"] {
        let mut denied_inv = make_invocation(
            AST_GREP_TOOL_ID,
            json!({ "pat": "hit($X)", "path": denied_target }),
            1,
        );
        denied_inv
            .granted_capabilities
            .clone_from(&single_file_grant);
        let err = confined_grep
            .execute(denied_inv, make_ctx(broker.clone()))
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for `{denied_target}` under single-file grant, got {err:?}"
        );
    }

    // 2. Concurrently created nested ancestor directories (`src/raced/deep`) must be authorized
    //    via `fs_list` before walk results are accepted.
    let racing_proxy = Arc::new(ConcurrentDirPlantingProxy {
        inner: broker.clone(),
        root_disk_path: ws.root.clone(),
        planted: std::sync::atomic::AtomicBool::new(false),
        listed_paths: std::sync::Mutex::new(Vec::new()),
    });
    let walk_out = confined_grep
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "hit($X)", "path": "src" }),
                1,
            ),
            make_ctx(racing_proxy.clone()),
        )
        .await
        .unwrap();
    assert_eq!(walk_out.details_json["match_count"], 4);

    let listed = racing_proxy.listed_paths.lock().unwrap().clone();
    assert!(
        listed.iter().any(|path| path == "src/raced"),
        "expected concurrently created ancestor `src/raced` to be authorized via fs_list, saw {listed:?}"
    );
    assert!(
        listed.iter().any(|path| path == "src/raced/deep"),
        "expected concurrently created nested dir `src/raced/deep` to be authorized via fs_list, saw {listed:?}"
    );

    drop(confined_grep);
    drop(racing_proxy);
    drop(broker);
}

#[tokio::test]
async fn ast_grep_warns_and_ast_edit_aborts_without_writes_when_matcher_step_budget_exhausted() {
    let ws = TempWorkspace::new("step-budget-tools");
    let orig = format!("fn f() {{ {}; }}\n", "x ".repeat(180));
    ws.write_file("src/heavy.rs", &orig);

    let broker = build_broker(&ws.root, true, 1);
    let pat = "$$$A x $$$B x $$$C x $$$D never_here";

    let grep_out = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": pat, "path": "src/heavy.rs" }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!grep_out.is_error);
    assert_eq!(grep_out.details_json["limit_reached"], true);
    assert!(
        grep_out.details_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warn| warn
                .as_str()
                .is_some_and(|text| text.contains("matcher step budget")))
    );

    let edit_out = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": pat, "out": "replaced" }],
                    "path": "src/heavy.rs",
                    "dry_run": false
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(edit_out.is_error);
    assert_eq!(edit_out.details_json["applied"], false);
    assert_eq!(ws.read_file("src/heavy.rs"), orig);

    drop(broker);
}

#[tokio::test]
async fn ast_grep_truncates_nested_large_matches_and_ast_edit_aborts_amplified_nested_file() {
    let ws = TempWorkspace::new("nested-memory-bounds");
    let payload = "z".repeat(1_500_000);
    let nested = format!(
        "{}\"{payload}\"{}\n",
        "{".repeat(MAX_NESTING_DEPTH),
        "}".repeat(MAX_NESTING_DEPTH)
    );
    assert!(nested.len() < MAX_AST_FILE_BYTES);
    for idx in 0..4 {
        ws.write_file(&format!("nested/file_{idx}.rs"), &nested);
    }

    let broker = build_broker(&ws.root, true, 1);

    // `ast_grep` truncates match texts and captures during materialization and bounds retained
    // page hits instead of buffering gigabytes across nested 1.5 MiB files.
    let grep_out = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "{ $$$BODY }",
                    "path": "nested",
                    "max_matches_per_file": 200,
                    "limit": 200
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!grep_out.is_error);
    assert_eq!(grep_out.details_json["total_matches"], 800);
    assert_eq!(grep_out.details_json["file_count"], 4);
    assert_eq!(grep_out.details_json["output_truncated"], true);
    assert_eq!(grep_out.details_json["limit_reached"], true);
    let text_len = match grep_out.content_blocks.first() {
        Some(ContentBlock::Text { text }) => text.len(),
        other => panic!("expected text content block, got {other:?}"),
    };
    assert!(text_len <= MAX_AST_GREP_OUTPUT_BYTES);
    let matches_json = grep_out.details_json["matches"].as_array().unwrap();
    assert_ne!(matches_json.len(), 0);
    assert!(
        serde_json::to_string(&grep_out.details_json["matches"])
            .unwrap()
            .len()
            <= MAX_AST_GREP_OUTPUT_BYTES
    );
    for item in matches_json {
        assert!(item["text"].as_str().unwrap().len() <= MAX_MATCH_TEXT_BYTES);
        assert!(item["captures"]["BODY"].as_str().unwrap().len() <= MAX_MATCH_TEXT_BYTES);
    }

    // Offset pagination (`skip`) continues to report exact totals without retaining skipped hits.
    let paged_out = AstGrepTool::new()
        .execute(
            make_invocation(
                AST_GREP_TOOL_ID,
                json!({
                    "pat": "{ $$$BODY }",
                    "path": "nested",
                    "max_matches_per_file": 200,
                    "skip": 798,
                    "limit": 5
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(!paged_out.is_error);
    assert_eq!(paged_out.details_json["total_matches"], 800);
    assert_eq!(paged_out.details_json["match_count"], 2);
    assert_eq!(
        paged_out.details_json["matches"][0]["path"],
        "nested/file_3.rs"
    );

    // `ast_edit` fails closed inside `MatchSearchCtx` without rewriting or allocating gigabytes.
    let edit_out = AstEditTool::new()
        .execute(
            make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "{ $$$BODY }", "out": "{ /* rewritten */ }" }],
                    "path": "nested/file_0.rs",
                    "dry_run": false
                }),
                1,
            ),
            make_ctx(broker.clone()),
        )
        .await
        .unwrap();
    assert!(edit_out.is_error);
    assert_eq!(edit_out.details_json["applied"], false);
    assert!(
        edit_out.details_json["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("materialized match and capture bytes"))
    );
    assert_eq!(ws.read_file("nested/file_0.rs"), nested);

    drop(broker);
}

/// Recording proxy tracking every `fs_read` path and requested `max_bytes` so tests prove
/// unauthorized extensions and oversized files are never read through the broker.
struct ReadRecordingProxy {
    inner: Arc<ConfinedFsCapBroker>,
    reads: std::sync::Mutex<Vec<(String, u32)>>,
}

#[async_trait]
impl HostCapProxy for ReadRecordingProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.reads
            .lock()
            .unwrap()
            .push((req.relative_path.as_str().to_owned(), req.max_bytes));
        self.inner.fs_read(req).await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.inner.fs_list(req).await
    }

    async fn fs_write(&self, req: HostFsWriteRequest) -> Result<HostFsWriteResponse, SdkError> {
        self.inner.fs_write(req).await
    }

    async fn fs_stat(&self, req: HostFsStatRequest) -> Result<HostFsStatResponse, SdkError> {
        self.inner.fs_stat(req).await
    }

    async fn fs_glob(&self, req: HostFsGlobRequest) -> Result<HostFsGlobResponse, SdkError> {
        self.inner.fs_glob(req).await
    }
}

#[tokio::test]
async fn confined_and_brokered_discovery_enforces_extension_and_read_byte_grants() {
    let ws = TempWorkspace::new("grant-read-constraints");
    ws.write_file("src/allowed_small.rs", "fn ok() { probe(1); }\n");
    ws.write_file(
        "src/allowed_large.rs",
        &format!("fn big() {{ probe(2); }}\n// {}\n", "x".repeat(300)),
    );
    ws.write_file("src/disallowed.ts", "function bad() { probe(3); }\n");

    let broker = build_broker(&ws.root, false, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();
    let restricted_grants = vec![CapabilitySpec::FsRead {
        root_handle: handle.clone(),
        subpath: Some(RelativeResourcePath::parse("src").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(128),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: vec![".rs".to_owned()],
        },
    }];

    let grep_tools = [
        AstGrepTool::new().with_direct_confined_root(handle.clone(), safe_dir.clone()),
        AstGrepTool::new(),
    ];

    for tool in &grep_tools {
        let recorder = Arc::new(ReadRecordingProxy {
            inner: broker.clone(),
            reads: std::sync::Mutex::new(Vec::new()),
        });
        let mut dir_inv = make_invocation(
            AST_GREP_TOOL_ID,
            json!({ "pat": "probe($X)", "path": "src" }),
            1,
        );
        dir_inv.granted_capabilities.clone_from(&restricted_grants);

        let out = tool
            .execute(dir_inv, make_ctx(recorder.clone()))
            .await
            .unwrap();
        assert!(!out.is_error);
        assert_eq!(out.details_json["match_count"], 1);
        assert_eq!(
            out.details_json["matches"][0]["path"],
            "src/allowed_small.rs"
        );

        let reads = recorder.reads.lock().unwrap().clone();
        assert!(
            reads
                .iter()
                .all(|(path, max_bytes)| path == "src/allowed_small.rs" && *max_bytes <= 128),
            "disallowed extensions or oversized files must never be read and chunk size must honor max_read_bytes: {reads:?}"
        );

        // Explicit single-file targets violating `allowed_extensions` or `max_read_bytes` fail closed.
        for denied_path in ["src/disallowed.ts", "src/allowed_large.rs"] {
            let mut file_inv = make_invocation(
                AST_GREP_TOOL_ID,
                json!({ "pat": "probe($X)", "path": denied_path }),
                1,
            );
            file_inv.granted_capabilities.clone_from(&restricted_grants);
            let err = tool
                .execute(file_inv, make_ctx(recorder.clone()))
                .await
                .unwrap_err();
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "expected CapabilityDenied for `{denied_path}`, got {err:?}"
            );
        }
    }

    // Minimal `ReadListOnlyProxy` (BFS fallback and `with_confined_root` fallback) enforces the
    // exact same per-file extension and byte constraints.
    let minimal_proxy: Arc<dyn HostCapProxy> = Arc::new(ReadListOnlyProxy {
        inner: broker.clone(),
    });
    for tool in [
        AstGrepTool::new(),
        AstGrepTool::new().with_confined_root(handle.clone(), safe_dir.clone()),
    ] {
        let mut dir_inv = make_invocation(
            AST_GREP_TOOL_ID,
            json!({ "pat": "probe($X)", "path": "src" }),
            1,
        );
        dir_inv.granted_capabilities.clone_from(&restricted_grants);
        let out = tool
            .execute(dir_inv, make_ctx(minimal_proxy.clone()))
            .await
            .unwrap();
        assert_eq!(out.details_json["match_count"], 1);
        assert_eq!(
            out.details_json["matches"][0]["path"],
            "src/allowed_small.rs"
        );
    }

    // Dry-run `ast_edit` under the same restricted `FsRead`-only grant previews only allowed files.
    let confined_edit = AstEditTool::new().with_direct_confined_root(handle, safe_dir);
    let mut dry_inv = make_invocation(
        AST_EDIT_TOOL_ID,
        json!({
            "ops": [{ "pat": "probe($X)", "out": "done($X)" }],
            "path": "src",
            "dry_run": true
        }),
        1,
    );
    dry_inv.granted_capabilities.clone_from(&restricted_grants);
    let dry_out = confined_edit
        .execute(dry_inv, make_ctx(broker.clone()))
        .await
        .unwrap();
    assert!(!dry_out.is_error);
    assert_eq!(dry_out.details_json["files_touched"], 1);
    assert_eq!(
        dry_out.details_json["files"][0]["path"],
        "src/allowed_small.rs"
    );

    drop(confined_edit);
    drop(grep_tools);
    drop(minimal_proxy);
    drop(broker);
}

#[tokio::test]
async fn ast_edit_apply_enforces_fs_write_grants_subpath_and_max_write_bytes() {
    let ws = TempWorkspace::new("grant-write-constraints");
    let orig_ok = "fn ok() { old_fn(1); }\n";
    let orig_grow = "fn grow() { old_fn(2); }\n";
    let orig_locked = "fn locked() { old_fn(3); }\n";
    let orig_ts = "function skip() { old_fn(4); }\n";

    let broker = build_broker(&ws.root, true, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();

    let edit_tools = [
        AstEditTool::new().with_direct_confined_root(handle.clone(), safe_dir),
        AstEditTool::new(),
    ];

    for tool in &edit_tools {
        ws.write_file("src/writable/ok.rs", orig_ok);
        ws.write_file("src/writable/grow.rs", orig_grow);
        ws.write_file("src/readonly/locked.rs", orig_locked);
        ws.write_file("src/writable/skip.ts", orig_ts);

        // Non-dry-run edit with read-only grants (no `FsWrite`) fails closed.
        let read_only_grants = vec![CapabilitySpec::FsRead {
            root_handle: handle.clone(),
            subpath: Some(RelativeResourcePath::parse("src").unwrap()),
            constraints: FsConstraints {
                max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        }];
        let mut no_write_inv = make_invocation(
            AST_EDIT_TOOL_ID,
            json!({
                "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                "path": "src",
                "dry_run": false
            }),
            1,
        );
        no_write_inv.granted_capabilities = read_only_grants;
        let err = tool
            .execute(no_write_inv, make_ctx(broker.clone()))
            .await
            .unwrap_err();
        assert!(matches!(err, SdkError::CapabilityDenied(_)));
        assert_eq!(ws.read_file("src/writable/ok.rs"), orig_ok);

        // Scoped `FsWrite` (`src/writable`) + extension-restricted `FsRead` (`.rs`) rejects
        // outside targets and rewrites ONLY authorized `.rs` files beneath `src/writable`.
        let scoped_grants = vec![
            CapabilitySpec::FsRead {
                root_handle: handle.clone(),
                subpath: Some(RelativeResourcePath::parse("src").unwrap()),
                constraints: FsConstraints {
                    max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: vec![".rs".to_owned()],
                },
            },
            CapabilitySpec::FsWrite {
                root_handle: handle.clone(),
                subpath: Some(RelativeResourcePath::parse("src/writable").unwrap()),
                max_write_bytes: Some(128),
            },
        ];

        for denied_scope in ["src/readonly", "src/readonly/locked.rs"] {
            let mut denied_inv = make_invocation(
                AST_EDIT_TOOL_ID,
                json!({
                    "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                    "path": denied_scope,
                    "dry_run": false
                }),
                1,
            );
            denied_inv.granted_capabilities.clone_from(&scoped_grants);
            let denied_err = tool
                .execute(denied_inv, make_ctx(broker.clone()))
                .await
                .unwrap_err();
            assert!(
                matches!(denied_err, SdkError::CapabilityDenied(_)),
                "expected CapabilityDenied for write scope `{denied_scope}`, got {denied_err:?}"
            );
        }

        // Rewritten output exceeding `max_write_bytes` fails closed during staging before any write.
        let mut over_cap_inv = make_invocation(
            AST_EDIT_TOOL_ID,
            json!({
                "ops": [{
                    "pat": "old_fn($X)",
                    "out": format!("expanded_call(\"{}\", $X)", "a".repeat(140))
                }],
                "path": "src/writable",
                "dry_run": false
            }),
            1,
        );
        over_cap_inv.granted_capabilities.clone_from(&scoped_grants);
        let over_cap_err = tool
            .execute(over_cap_inv, make_ctx(broker.clone()))
            .await
            .unwrap_err();
        assert!(matches!(over_cap_err, SdkError::CapabilityDenied(_)));
        assert_eq!(ws.read_file("src/writable/ok.rs"), orig_ok);
        assert_eq!(ws.read_file("src/writable/grow.rs"), orig_grow);

        // Directory-wide edit on `src` writes only `.rs` files inside `src/writable` within
        // `max_write_bytes`, leaving `src/readonly/locked.rs` and `src/writable/skip.ts` intact.
        let mut allowed_inv = make_invocation(
            AST_EDIT_TOOL_ID,
            json!({
                "ops": [{ "pat": "old_fn($X)", "out": "new_fn($X)" }],
                "path": "src",
                "dry_run": false
            }),
            1,
        );
        allowed_inv.granted_capabilities = scoped_grants;
        let out = tool
            .execute(allowed_inv, make_ctx(broker.clone()))
            .await
            .unwrap();
        assert!(!out.is_error);
        assert_eq!(out.details_json["applied"], true);
        assert_eq!(out.details_json["files_touched"], 2);
        assert_eq!(
            ws.read_file("src/writable/ok.rs"),
            "fn ok() { new_fn(1); }\n"
        );
        assert_eq!(
            ws.read_file("src/writable/grow.rs"),
            "fn grow() { new_fn(2); }\n"
        );
        assert_eq!(ws.read_file("src/readonly/locked.rs"), orig_locked);
        assert_eq!(ws.read_file("src/writable/skip.ts"), orig_ts);
    }

    drop(edit_tools);
    drop(broker);
}

#[tokio::test]
async fn slash_only_globs_fail_consistently_across_brokered_and_confined_modes() {
    let ws = TempWorkspace::new("slash-only-globs");
    ws.write_file("src/lib.rs", "fn demo() { hit(1); }\n");

    let broker = build_broker(&ws.root, true, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();

    let grep_tools = [
        AstGrepTool::new(),
        AstGrepTool::new().with_direct_confined_root(handle.clone(), safe_dir.clone()),
    ];
    let edit_tools = [
        AstEditTool::new(),
        AstEditTool::new().with_direct_confined_root(handle, safe_dir),
    ];

    let invalid_filter_cases = [
        json!({ "exclude": ["/"] }),
        json!({ "exclude": ["./"] }),
        json!({ "glob": "!/" }),
        json!({ "glob": "/" }),
        json!({ "glob": "///" }),
        json!({ "glob": "./" }),
    ];

    for extra in &invalid_filter_cases {
        for tool in &grep_tools {
            let mut args = json!({ "pat": "hit($X)", "path": "." });
            if let (Some(dst), Some(src)) = (args.as_object_mut(), extra.as_object()) {
                for (key, val) in src {
                    dst.insert(key.clone(), val.clone());
                }
            }
            let err = tool
                .execute(
                    make_invocation(AST_GREP_TOOL_ID, args, 1),
                    make_ctx(broker.clone()),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, SdkError::InvalidArgument(_)),
                "expected InvalidArgument in ast_grep for {extra}, got {err:?}"
            );
        }

        for tool in &edit_tools {
            let mut args = json!({
                "ops": [{ "pat": "hit($X)", "out": "miss($X)" }],
                "path": ".",
                "dry_run": true
            });
            if let (Some(dst), Some(src)) = (args.as_object_mut(), extra.as_object()) {
                for (key, val) in src {
                    dst.insert(key.clone(), val.clone());
                }
            }
            let err = tool
                .execute(
                    make_invocation(AST_EDIT_TOOL_ID, args, 1),
                    make_ctx(broker.clone()),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, SdkError::InvalidArgument(_)),
                "expected InvalidArgument in ast_edit for {extra}, got {err:?}"
            );
        }
    }

    drop(edit_tools);
    drop(grep_tools);
    drop(broker);
}

/// Recording proxy capturing `fs_glob`, `fs_list`, `fs_stat`, and `fs_read` calls so tests prove
/// `authorize_fs_glob` denials fall back cleanly to `authorize_fs_list`-gated traversal without
/// probing disallowed extensions or subdirectories.
struct CallRecordingProxy {
    inner: Arc<ConfinedFsCapBroker>,
    globs: std::sync::Mutex<Vec<String>>,
    lists: std::sync::Mutex<Vec<String>>,
    stats: std::sync::Mutex<Vec<String>>,
    reads: std::sync::Mutex<Vec<String>>,
}

impl CallRecordingProxy {
    fn new(inner: Arc<ConfinedFsCapBroker>) -> Self {
        Self {
            inner,
            globs: std::sync::Mutex::new(Vec::new()),
            lists: std::sync::Mutex::new(Vec::new()),
            stats: std::sync::Mutex::new(Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl HostCapProxy for CallRecordingProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.reads
            .lock()
            .unwrap()
            .push(req.relative_path.as_str().to_owned());
        self.inner.fs_read(req).await
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.lists
            .lock()
            .unwrap()
            .push(req.relative_path.as_str().to_owned());
        self.inner.fs_list(req).await
    }

    async fn fs_write(&self, req: HostFsWriteRequest) -> Result<HostFsWriteResponse, SdkError> {
        self.inner.fs_write(req).await
    }

    async fn fs_stat(&self, req: HostFsStatRequest) -> Result<HostFsStatResponse, SdkError> {
        self.stats
            .lock()
            .unwrap()
            .push(req.relative_path.as_str().to_owned());
        self.inner.fs_stat(req).await
    }

    async fn fs_glob(&self, req: HostFsGlobRequest) -> Result<HostFsGlobResponse, SdkError> {
        self.globs
            .lock()
            .unwrap()
            .push(req.relative_path.as_str().to_owned());
        self.inner.fs_glob(req).await
    }
}

#[tokio::test]
async fn fs_glob_denial_falls_back_to_fs_list_without_calling_glob_for_restricted_and_shallow_grants()
 {
    let ws = TempWorkspace::new("glob-denial-list-fallback");
    ws.write_file("src/top.rs", "fn top() { probe(1); }\n");
    ws.write_file("src/secret.env", "SECRET=probe(9)\n");
    ws.write_file("src/disallowed.ts", "function bad() { probe(2); }\n");
    ws.write_file("src/nested/deep.rs", "fn deep() { probe(3); }\n");
    ws.write_file("other/outside.rs", "fn out() { probe(4); }\n");

    let broker = build_broker(&ws.root, false, 1);
    let safe_dir = Arc::new(SafeDir::open(&ws.root).unwrap());
    let handle = ResourceHandleId::new("workspace").unwrap();

    let tools = [
        AstGrepTool::new(),
        AstGrepTool::new().with_confined_root(handle.clone(), safe_dir.clone()),
        AstGrepTool::new().with_direct_confined_root(handle.clone(), safe_dir.clone()),
    ];

    // 1. Extension-restricted recursive grant: `authorize_fs_glob` denies, so discovery MUST fall
    //    back to `fs_list`-gated traversal without ever invoking `HostCapProxy::fs_glob` or
    //    statting/reading disallowed extensions.
    let ext_grants = vec![CapabilitySpec::FsRead {
        root_handle: handle.clone(),
        subpath: Some(RelativeResourcePath::parse("src").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: vec![".rs".to_owned()],
        },
    }];

    for tool in &tools {
        let recorder = Arc::new(CallRecordingProxy::new(broker.clone()));
        let mut inv = make_invocation(
            AST_GREP_TOOL_ID,
            json!({ "pat": "probe($X)", "path": "src" }),
            1,
        );
        inv.granted_capabilities.clone_from(&ext_grants);
        let out = tool.execute(inv, make_ctx(recorder.clone())).await.unwrap();
        assert!(!out.is_error);
        assert_eq!(out.details_json["match_count"], 2);
        let matched_paths: Vec<&str> = out.details_json["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect();
        assert_eq!(matched_paths, vec!["src/nested/deep.rs", "src/top.rs"]);
        assert!(
            recorder.globs.lock().unwrap().is_empty(),
            "fs_glob must never be called when allowed_extensions is non-empty"
        );
        assert!(
            !recorder.lists.lock().unwrap().is_empty(),
            "fs_list must authorize directory traversal on fallback"
        );
        assert!(
            recorder.stats.lock().unwrap().iter().all(|path| {
                Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            }),
            "fs_stat must not probe disallowed extensions or directories"
        );
        assert!(
            recorder.reads.lock().unwrap().iter().all(|path| {
                Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            }),
            "fs_read must not read disallowed extensions"
        );
    }

    // 2. Non-recursive shallow list grant (`allow_subdirectories: false`): MUST match direct
    //    children of `src` without calling `fs_glob`, without listing `src/nested`, and without
    //    reading `src/nested/deep.rs`; explicitly targeting `src/nested` fails closed.
    let shallow_grants = vec![CapabilitySpec::FsRead {
        root_handle: handle.clone(),
        subpath: Some(RelativeResourcePath::parse("src").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
            allow_list_dir: true,
            allow_subdirectories: false,
            allowed_extensions: vec![".rs".to_owned()],
        },
    }];

    for tool in &tools {
        let recorder = Arc::new(CallRecordingProxy::new(broker.clone()));
        let mut inv = make_invocation(
            AST_GREP_TOOL_ID,
            json!({ "pat": "probe($X)", "path": "src" }),
            1,
        );
        inv.granted_capabilities.clone_from(&shallow_grants);
        let out = tool.execute(inv, make_ctx(recorder.clone())).await.unwrap();
        assert!(!out.is_error);
        assert_eq!(out.details_json["match_count"], 1);
        assert_eq!(out.details_json["matches"][0]["path"], "src/top.rs");
        assert!(recorder.globs.lock().unwrap().is_empty());
        assert_eq!(recorder.lists.lock().unwrap().as_slice(), &["src"]);
        assert_eq!(recorder.reads.lock().unwrap().as_slice(), &["src/top.rs"]);

        let mut nested_inv = make_invocation(
            AST_GREP_TOOL_ID,
            json!({ "pat": "probe($X)", "path": "src/nested" }),
            1,
        );
        nested_inv.granted_capabilities.clone_from(&shallow_grants);
        let denied = tool
            .execute(nested_inv, make_ctx(recorder.clone()))
            .await
            .unwrap_err();
        assert!(matches!(denied, SdkError::CapabilityDenied(_)));
    }

    // 3. Unrestricted recursive grant still uses fast brokered `fs_glob` in default brokered mode.
    let unrestricted_grants = vec![CapabilitySpec::FsRead {
        root_handle: handle,
        subpath: Some(RelativeResourcePath::parse("src").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(MAX_AST_FILE_BYTES as u64),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    let recorder = Arc::new(CallRecordingProxy::new(broker.clone()));
    let mut unrestricted_inv = make_invocation(
        AST_GREP_TOOL_ID,
        json!({ "pat": "probe($X)", "path": "src" }),
        1,
    );
    unrestricted_inv.granted_capabilities = unrestricted_grants;
    let out = AstGrepTool::new()
        .execute(unrestricted_inv, make_ctx(recorder.clone()))
        .await
        .unwrap();
    assert_eq!(out.details_json["match_count"], 3);
    assert_eq!(recorder.globs.lock().unwrap().as_slice(), &["src"]);

    drop(tools);
    drop(safe_dir);
    drop(broker);
}
