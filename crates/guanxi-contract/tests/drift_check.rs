//! Integration negative drift tests and schema completeness checks for `generate_contract` (`#56`).

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::artifact_paths::{SCHEMA_DIR_REL, SCHEMA_FILE_NAME, SCHEMA_REL, TS_REL};

const TS_DIR_REL: &str = "packages/contract-ts/src";

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!(
                "guanxi_drift_{}_{}_{}_{}",
                std::process::id(),
                nanos,
                id,
                label
            ));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("failed to create atomic temp dir `{}`: {e}", dir.display()),
            }
        }
        panic!("exhausted attempts to create unique temp dir for `{label}`");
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

struct GeneratedSnapshot {
    schema_bytes: Vec<u8>,
    ts_bytes: Vec<u8>,
}

fn generated_snapshot() -> &'static GeneratedSnapshot {
    static SNAPSHOT: OnceLock<GeneratedSnapshot> = OnceLock::new();
    SNAPSHOT.get_or_init(|| {
        let tmp = TempRoot::new("snapshot");
        let root_arg = tmp.path().to_str().expect("UTF-8 temp path");
        let out = run_generator(&["--write", "--root", root_arg]);
        assert!(
            out.status.success(),
            "snapshot --write failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let schema_bytes = fs::read(tmp.path().join(SCHEMA_REL)).expect("read snapshot schema");
        let ts_bytes = fs::read(tmp.path().join(TS_REL)).expect("read snapshot ts");
        GeneratedSnapshot {
            schema_bytes,
            ts_bytes,
        }
    })
}

fn seed_snapshot(root: &Path) {
    let snap = generated_snapshot();
    fs::create_dir_all(root.join(SCHEMA_DIR_REL)).expect("create schema dir");
    fs::create_dir_all(root.join(TS_DIR_REL)).expect("create ts dir");
    fs::write(root.join(SCHEMA_REL), &snap.schema_bytes).expect("seed schema");
    fs::write(root.join(TS_REL), &snap.ts_bytes).expect("seed ts");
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
fn temp_root_uses_0700_permissions_and_snapshot_check_is_idempotent() {
    let tmp = TempRoot::new("clean");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(tmp.path())
            .expect("stat temp root")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "TempRoot must be created with mode 0o700");
    }

    let root_arg = tmp.path().to_str().unwrap();
    seed_snapshot(tmp.path());
    let snap = generated_snapshot();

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
    assert_eq!(
        fs::read(tmp.path().join(SCHEMA_REL)).unwrap(),
        snap.schema_bytes
    );
    assert_eq!(fs::read(tmp.path().join(TS_REL)).unwrap(), snap.ts_bytes);
}

#[test]
fn mutating_ts_t2_proposed_to_broken_fails_check() {
    let tmp = TempRoot::new("ts_drift");
    let root_arg = tmp.path().to_str().unwrap();
    seed_snapshot(tmp.path());

    let ts_path = tmp.path().join(TS_REL);
    let original = fs::read_to_string(&ts_path).unwrap();
    assert!(
        original.contains("T2_PROPOSED"),
        "generated TS must contain T2_PROPOSED"
    );
    fs::write(&ts_path, original.replacen("T2_PROPOSED", "BROKEN", 1)).unwrap();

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
    seed_snapshot(tmp.path());

    let schema_path = tmp.path().join(SCHEMA_REL);
    let clean = fs::read_to_string(&schema_path).unwrap();

    // 1. Corrupt content
    fs::write(&schema_path, clean.replacen("T2_PROPOSED", "CORRUPT", 1)).unwrap();
    let res1 = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !res1.status.success(),
        "corrupted JSON Schema must fail --check"
    );
    assert!(String::from_utf8_lossy(&res1.stderr).contains(SCHEMA_REL));

    // 2. Introduce CRLF line endings
    fs::write(&schema_path, clean.replace('\n', "\r\n")).unwrap();
    let res2 = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !res2.status.success(),
        "CRLF line endings must fail --check"
    );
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
fn deleting_artifact_or_adding_unexpected_files_fails_check() {
    let tmp = TempRoot::new("missing_and_stale");
    let root_arg = tmp.path().to_str().unwrap();

    // 1. Missing TS file (also assert --check writes zero files in memory-only mode)
    seed_snapshot(tmp.path());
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
    seed_snapshot(tmp.path());
    fs::remove_file(tmp.path().join(SCHEMA_REL)).unwrap();
    let missing_schema = run_generator(&["--check", "--root", root_arg]);
    assert!(
        !missing_schema.status.success(),
        "deleting schema JSON must fail --check"
    );

    // 3. Extra stale.json, uppercase stale.JSON, nested sub/stale.json, and old.ts
    seed_snapshot(tmp.path());
    let stale_cases: &[(&str, &str)] = &[
        ("fixtures/schema/stale.json", "stale.json"),
        ("fixtures/schema/stale.JSON", "stale.JSON"),
        ("fixtures/schema/sub/stale.json", "sub/stale.json"),
        ("packages/contract-ts/src/old.ts", "old.ts"),
    ];
    for &(rel, needle) in stale_cases {
        let path = tmp.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, "{}\n").unwrap();
        let res = run_generator(&["--check", "--root", root_arg]);
        assert!(
            !res.status.success(),
            "unexpected `{rel}` must fail --check"
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains(needle),
            "stderr must report unexpected `{needle}`, got: {stderr}"
        );
        if rel.contains("/sub/") {
            let _ = fs::remove_dir_all(tmp.path().join("fixtures/schema/sub"));
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

#[test]
fn nonexistent_root_and_file_root_fail_cleanly() {
    let nonexistent = std::env::temp_dir().join(format!(
        "guanxi_nonexistent_root_{}_{}",
        std::process::id(),
        NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let arg = nonexistent.to_str().unwrap();
    assert!(!run_generator(&["--check", "--root", arg]).status.success());
    assert!(!run_generator(&["--write", "--root", arg]).status.success());
    assert!(
        !nonexistent.exists(),
        "--write must not create a missing --root"
    );

    let tmp = TempRoot::new("file_root");
    let file_path = tmp.path().join("not_a_dir");
    fs::write(&file_path, "x").unwrap();
    let farg = file_path.to_str().unwrap();
    assert!(!run_generator(&["--check", "--root", farg]).status.success());
    assert!(!run_generator(&["--write", "--root", farg]).status.success());
}

#[cfg(unix)]
#[test]
fn symlink_targets_symlink_parents_and_fifo_fail_without_hanging() {
    use std::os::unix::fs::symlink;
    use std::time::{Duration, Instant};

    let outside = TempRoot::new("outside");
    let target_file = outside.path().join("secret.txt");
    fs::write(&target_file, "DO_NOT_OVERWRITE").unwrap();

    // 1. Symlink target file
    let tmp_file = TempRoot::new("symlink_file");
    seed_snapshot(tmp_file.path());
    let schema_path = tmp_file.path().join(SCHEMA_REL);
    fs::remove_file(&schema_path).unwrap();
    symlink(&target_file, &schema_path).unwrap();
    let rarg = tmp_file.path().to_str().unwrap();
    let chk = run_generator(&["--check", "--root", rarg]);
    assert!(!chk.status.success(), "symlink target must fail --check");
    assert!(String::from_utf8_lossy(&chk.stderr).contains("symlink"));
    let wr = run_generator(&["--write", "--root", rarg]);
    assert!(!wr.status.success(), "symlink target must fail --write");
    assert_eq!(
        fs::read_to_string(&target_file).unwrap(),
        "DO_NOT_OVERWRITE",
        "symlink target outside root must never be overwritten"
    );

    // 2. Symlink parent directory beneath --root
    let tmp_parent = TempRoot::new("symlink_parent");
    let outside_dir = outside.path().join("schema_real");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(
        outside_dir.join(SCHEMA_FILE_NAME),
        &generated_snapshot().schema_bytes,
    )
    .unwrap();
    fs::create_dir_all(tmp_parent.path().join("fixtures")).unwrap();
    symlink(&outside_dir, tmp_parent.path().join(SCHEMA_DIR_REL)).unwrap();
    fs::create_dir_all(tmp_parent.path().join(TS_DIR_REL)).unwrap();
    fs::write(
        tmp_parent.path().join(TS_REL),
        &generated_snapshot().ts_bytes,
    )
    .unwrap();
    let parg = tmp_parent.path().to_str().unwrap();
    assert!(
        !run_generator(&["--check", "--root", parg]).status.success(),
        "symlink parent beneath --root must fail --check"
    );
    assert!(
        !run_generator(&["--write", "--root", parg]).status.success(),
        "symlink parent beneath --root must fail --write"
    );

    // 3. FIFO at target path must fail promptly without hanging
    let tmp_fifo = TempRoot::new("fifo");
    seed_snapshot(tmp_fifo.path());
    let fifo_path = tmp_fifo.path().join(SCHEMA_REL);
    fs::remove_file(&fifo_path).unwrap();
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("execute mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed");

    let mut child = Command::new(env!("CARGO_BIN_EXE_generate_contract"))
        .args(["--check", "--root", tmp_fifo.path().to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn generate_contract on FIFO");

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait") {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("generate_contract --check hung on FIFO");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success(), "FIFO target must fail --check");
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
        // 10b. rpc replay minimal additive slice (#97)
        "OperationKey",
        "VersionCapabilitiesResponse",
        "IdempotentRpcRequest",
        "GetOperationReceiptRequest",
        "OperationReceiptState",
        "AbsentReceiptState",
        "AbsentReceiptErrorData",
        "DeliveryState",
        "OperationReceipt",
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
