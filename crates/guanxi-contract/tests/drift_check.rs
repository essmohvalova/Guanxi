//! Integration negative drift tests and schema completeness checks for `generate_contract` (`#56`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const SCHEMA_REL: &str = "fixtures/schema/guanxi-contract-v0.9.schema.json";
const TS_REL: &str = "packages/contract-ts/src/index.ts";

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "guanxi_drift_test_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clean stale temp dir");
        }
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_generator(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_generate_contract"))
        .args(args)
        .output()
        .expect("failed to execute generate_contract binary")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn clean_write_then_check_succeeds_and_is_idempotent() {
    let tmp = TempRoot::new("clean");
    let root_arg = tmp.path().to_str().unwrap();

    let w1 = run_generator(&["--write", "--root", root_arg]);
    assert!(
        w1.status.success(),
        "initial --write failed: {}",
        String::from_utf8_lossy(&w1.stderr)
    );

    let schema_1 = fs::read(tmp.path().join(SCHEMA_REL)).expect("read generated schema");
    let ts_1 = fs::read(tmp.path().join(TS_REL)).expect("read generated ts");

    let c1 = run_generator(&["--check", "--root", root_arg]);
    assert!(
        c1.status.success(),
        "clean --check must exit 0, stderr: {}",
        String::from_utf8_lossy(&c1.stderr)
    );
    assert!(
        String::from_utf8_lossy(&c1.stdout).contains("0 drift"),
        "expected 0 drift summary in stdout"
    );

    // Second --write must produce byte-for-byte identical outputs.
    let w2 = run_generator(&["--write", "--root", root_arg]);
    assert!(w2.status.success(), "second --write failed");
    assert_eq!(fs::read(tmp.path().join(SCHEMA_REL)).unwrap(), schema_1);
    assert_eq!(fs::read(tmp.path().join(TS_REL)).unwrap(), ts_1);
}

#[test]
fn mutating_ts_t2_proposed_to_broken_fails_check() {
    let tmp = TempRoot::new("ts_drift");
    let root_arg = tmp.path().to_str().unwrap();

    assert!(run_generator(&["--write", "--root", root_arg])
        .status
        .success());

    let ts_path = tmp.path().join(TS_REL);
    let original = fs::read_to_string(&ts_path).unwrap();
    assert!(
        original.contains("T2_PROPOSED"),
        "generated TS must contain T2_PROPOSED"
    );
    let mutated = original.replacen("T2_PROPOSED", "BROKEN", 1);
    fs::write(&ts_path, mutated).unwrap();

    let check = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !check.status.success(),
        "mutating T2_PROPOSED -> BROKEN must cause non-zero exit"
    );
    let stderr = String::from_utf8_lossy(&check.stderr);
    assert!(
        stderr.contains(TS_REL),
        "stderr must name drifted TS path, got: {stderr}"
    );
    assert!(
        stderr.contains("--write"),
        "stderr must include --write regeneration hint, got: {stderr}"
    );
}

#[test]
fn corrupting_schema_content_crlf_or_trailing_newline_fails_check() {
    let tmp = TempRoot::new("schema_drift");
    let root_arg = tmp.path().to_str().unwrap();

    assert!(run_generator(&["--write", "--root", root_arg])
        .status
        .success());

    let schema_path = tmp.path().join(SCHEMA_REL);
    let clean = fs::read_to_string(&schema_path).unwrap();

    // 1. Corrupt content
    fs::write(&schema_path, clean.replacen("T2_PROPOSED", "CORRUPT", 1)).unwrap();
    let res1 = run_generator(&["--check", "--root", root_arg]);
    assert!(!res1.status.success(), "corrupted JSON Schema must fail --check");
    assert!(String::from_utf8_lossy(&res1.stderr).contains(SCHEMA_REL));

    // 2. Introduce CRLF line endings
    fs::write(&schema_path, clean.replace('\n', "\r\n")).unwrap();
    let res2 = run_generator(&["--check", "--root", root_arg]);
    assert!(!res2.status.success(), "CRLF line endings must fail --check");
    assert!(String::from_utf8_lossy(&res2.stderr).contains("CRLF"));

    // 3. Remove trailing newline
    fs::write(&schema_path, clean.trim_end_matches('\n')).unwrap();
    let res3 = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !res3.status.success(),
        "missing trailing LF must fail --check"
    );
    assert!(String::from_utf8_lossy(&res3.stderr).contains("trailing LF"));
}

#[test]
fn deleting_artifact_or_adding_unexpected_schema_json_fails_check() {
    let tmp = TempRoot::new("missing_and_stale");
    let root_arg = tmp.path().to_str().unwrap();

    // 1. Missing TS file (also assert --check writes zero files in memory-only mode)
    assert!(run_generator(&["--write", "--root", root_arg])
        .status
        .success());
    let ts_path = tmp.path().join(TS_REL);
    fs::remove_file(&ts_path).unwrap();
    let missing_ts = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !missing_ts.status.success(),
        "deleting index.ts must fail --check"
    );
    assert!(
        !ts_path.exists(),
        "--check must remain strictly in-memory and never recreate missing files"
    );

    // 2. Missing schema file
    assert!(run_generator(&["--write", "--root", root_arg])
        .status
        .success());
    fs::remove_file(tmp.path().join(SCHEMA_REL)).unwrap();
    let missing_schema = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !missing_schema.status.success(),
        "deleting schema JSON must fail --check"
    );

    // 3. Extra unexpected *.json in fixtures/schema/
    assert!(run_generator(&["--write", "--root", root_arg])
        .status
        .success());
    let stale_path = tmp.path().join("fixtures/schema/stale.json");
    fs::write(&stale_path, "{}\n").unwrap();
    let stale_check = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !stale_check.status.success(),
        "unexpected stale.json in fixtures/schema/ must fail --check"
    );
    let stderr = String::from_utf8_lossy(&stale_check.stderr);
    assert!(
        stderr.contains("stale.json"),
        "stderr must report unexpected stale.json, got: {stderr}"
    );
}

#[test]
fn check_without_root_resolves_repo_via_manifest_dir_independent_of_cwd() {
    let out = Command::new(env!("CARGO_BIN_EXE_generate_contract"))
        .arg("--check")
        .current_dir(std::env::temp_dir())
        .output()
        .expect("execute generate_contract from temp_dir");
    assert!(
        out.status.success(),
        "--check without --root must work from any CWD; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_rejects_missing_conflicting_or_unknown_flags() {
    for bad_args in [
        &[][..],
        &["--write", "--check"][..],
        &["--unknown"][..],
        &["--check", "--root"][..],
    ] {
        let out = run_generator(bad_args);
        assert!(
            !out.status.success(),
            "expected CLI error for args {bad_args:?}"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Usage:"),
            "expected usage message in stderr for args {bad_args:?}"
        );
    }

    // Regression (P3): `--write --root --check` must fail with exit 2 and write zero files.
    let tmp = TempRoot::new("root_flag_collision");
    let out = Command::new(env!("CARGO_BIN_EXE_generate_contract"))
        .args(["--write", "--root", "--check"])
        .current_dir(tmp.path())
        .output()
        .expect("execute generate_contract with conflicting --root flag");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit code 2 for `--write --root --check`"
    );
    assert!(
        fs::read_dir(tmp.path()).unwrap().next().is_none(),
        "`--write --root --check` must not create any files or directories"
    );
}

#[test]
fn committed_schema_and_ts_export_all_required_spec_and_rpc_types() {
    let root = repo_root();
    let schema_raw = fs::read_to_string(root.join(SCHEMA_REL))
        .expect("committed fixtures/schema/guanxi-contract-v0.9.schema.json must exist");
    let ts_raw = fs::read_to_string(root.join(TS_REL))
        .expect("committed packages/contract-ts/src/index.ts must exist");

    let schema: serde_json::Value =
        serde_json::from_str(&schema_raw).expect("schema file must be valid JSON");
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );

    let defs = schema["$defs"]
        .as_object()
        .expect("schema must contain $defs object");

    // Extract all `export type <Name>` and `export interface <Name>` identifiers from index.ts.
    let mut ts_exports = BTreeSet::new();
    for line in ts_raw.lines() {
        let rest = line
            .strip_prefix("export type ")
            .or_else(|| line.strip_prefix("export interface "));
        if let Some(after) = rest {
            if let Some(name) = after.split_whitespace().next() {
                let clean = name.trim_end_matches(['=', '{', ';']);
                assert!(
                    ts_exports.insert(clean.to_owned()),
                    "duplicate TS export `{clean}`"
                );
            }
        }
    }

    // Every $defs entry must be exported in index.ts, and ContractSchemaRoot must NOT be exported.
    assert!(!ts_exports.contains("ContractSchemaRoot"));
    assert!(ts_exports.contains("JsonValue"));
    for def_name in defs.keys() {
        assert!(
            ts_exports.contains(def_name),
            "$defs/{def_name} is missing from packages/contract-ts/src/index.ts"
        );
    }

    // Exhaustive key types from docs/architecture/contract-v1-spec.md (9 modules + DLP/TOFU + RPC).
    let required_types = [
        // 1. task_handoff
        "TaskId",
        "ActorRole",
        "TaskState",
        "TaskSpec",
        "VerifierOutcome",
        "VerifierVerdict",
        "CompactionSummary",
        "TaskJournalEntry",
        "HandoffEnvelope",
        // 2. policy
        "TrustLevel",
        "ActionClass",
        "EgressZone",
        "BudgetEnvelope",
        "TaintLevel",
        "PolicyRequestContext",
        "ActionEnvelope",
        "GrantToken",
        "SubgrantRequest",
        "PolicyEffect",
        "PolicyDecision",
        // 3. vault_ipc + DLP/TOFU seam (ADR-0004)
        "VaultRef",
        "VaultMode",
        "DataSensitivityClass",
        "DlpAction",
        "DlpVerdict",
        "PeerTrustScope",
        "VaultResolveRequest",
        "VaultResolveResult",
        "DomainTrustBinding",
        "IpcPeerIdentity",
        "SecUiApproval",
        // 4. governor
        "GovernorPhase",
        "ProcessSignal",
        "PauseCommand",
        "PauseAck",
        "ResumeAck",
        "SidecarStopPolicy",
        "ResourceSnapshot",
        // 5. capability
        "InstallScope",
        "ResourceRequirements",
        "CapabilitySelector",
        "CapabilityManifest",
        "CapabilityInvocation",
        "CapabilityInvocationResult",
        "CapabilityDiff",
        "SkillCheckReport",
        // 6. intake
        "TriggerKind",
        "TriggerSpec",
        "ConnectorManifest",
        // 7. mesh_ops
        "FencingEpoch",
        "LeaseScope",
        "TaskLocality",
        "SleepHandoffBudget",
        "QuotaEntryState",
        "PeerQuotaLedgerEntry",
        "PeerRevokeCommand",
        "PeerRevokeAck",
        "BackupPreHook",
        "CustomProbe",
        // 8. memory_otel
        "MemoryTier",
        "ActrDecayParams",
        "MemoryDecayClass",
        "MemoryEntry",
        "ColdArchiveIndexEntry",
        "OtelRecordV1",
        // 9. agui
        "KeyValueItem",
        "FormFieldType",
        "FormField",
        "ActionButtonStyle",
        "StructuredPanelNode",
        "StructuredPanel",
        "PanelActionCallback",
        "PanelActionAck",
        "AgUiEvent",
        "AgUiEnvelope",
        // 10. rpc
        "RpcId",
        "RpcErrorCode",
        "RpcErrorObject",
        "RpcRequest",
        "RpcSuccessResponse",
        "RpcErrorResponse",
        "RpcResponse",
        "RpcMethod",
        "HealthResponse",
        "VersionResponse",
        "ShutdownRequest",
        "ShutdownAck",
        "MintSubgrantParams",
        "TaskRecord",
        "AppendJournalAck",
        "TaskIdParams",
        "AcquireLeaseRequest",
        "LeaseGrant",
        "MemoryPutAck",
        "MemoryQueryRequest",
        "MemoryQueryResponse",
        "ConfirmT2Request",
        "CapabilityListResponse",
        "PollEventsRequest",
        "PollEventsResponse",
    ];

    assert_eq!(
        defs.len(),
        required_types.len(),
        "update required_types list if $defs changed"
    );
    for name in required_types {
        assert!(defs.contains_key(name), "missing required `$defs/{name}`");
        assert!(
            ts_exports.contains(name),
            "missing required TS export `{name}`"
        );
    }
}
