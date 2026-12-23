#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use guanxi_contract::capability::InstallScope;
use guanxi_contract::policy::EgressZone;
use guanxid::authorization::{sha256_bytes, to_lower_hex};
use guanxid::storage::restore::{
    boot_begin_tx, canonical_artifact_bytes, canonical_envelope_sha256, confirm_boot_tx, init_tx,
    load_confirmed_tx, prepare_tx, state_tx, switch_tx, ArtifactPart, BootDecision, BuildEnvelope,
    BuildKind, BuildManifest, DeclaredPermissions, DependencyVersion, PluginManifest,
    PreparedBuild, PreparedGeneration, RestoreState, SwitchRequest, TrustedBuildPin,
    TrustedChannel, TrustedRecoveryAuthority, VerifiedGeneration,
};
use guanxid::storage::{
    init_zeroizing_allocator, OpenMode, ProfileId, ProfileResolver, ProfileStorage,
    ResolvedProfile, SqlValue, StorageConfig, StorageError, StorageKey, SynchronousMode,
};

pub const HELPER_ENV: &str = "GUANXI_RESTORE_TEST_HELPER";
pub const HELPER_ARG_PREFIX: &str = "GUANXI_RESTORE_ARG_";
pub const CRASH_EXIT_CODE: i32 = 77;
pub const SCHEMA_VERSION: u32 = 3;
pub const INDEX_METADATA_VERSION: u64 = 15;
pub const SAFE_ID: &str = "gen-builtin-safe";
pub const A_ID: &str = "gen-alpha-a";
pub const B_ID: &str = "gen-alpha-b";
pub const REVOKED_ID: &str = "gen-alpha-revoked";
pub const INCOMPATIBLE_ID: &str = "gen-incompatible";
pub const OWNER: &str = "owner-synthetic-1";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!("gx-restore-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temp dir: {err}"),
            }
        }
        panic!("exhausted temp dir attempts for {tag}");
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn unique_profile(base: &str) -> ProfileId {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    ProfileId::new(format!("{base}-{}-{seq}", std::process::id())).expect("valid profile id")
}

pub struct StaticResolver {
    path: PathBuf,
    key_byte: u8,
}

impl StaticResolver {
    pub fn new(path: PathBuf, key_byte: u8) -> Self {
        Self { path, key_byte }
    }
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes([self.key_byte; 32])?,
        })
    }
}

fn config() -> StorageConfig {
    StorageConfig {
        synchronous: SynchronousMode::Full,
        schema_version: SCHEMA_VERSION,
        ..StorageConfig::default()
    }
}

pub fn open_create(path: &Path, profile: &ProfileId, key_byte: u8) -> ProfileStorage {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    ProfileStorage::open(
        &StaticResolver::new(path.to_path_buf(), key_byte),
        profile.clone(),
        OpenMode::CreateNew,
        config(),
    )
    .expect("create synthetic profile db")
}

pub fn open_existing(path: &Path, profile: &ProfileId, key_byte: u8) -> ProfileStorage {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    ProfileStorage::open(
        &StaticResolver::new(path.to_path_buf(), key_byte),
        profile.clone(),
        OpenMode::OpenExisting,
        config(),
    )
    .expect("reopen synthetic profile db")
}

fn hex_64(prefix: &str) -> String {
    let mut out = String::with_capacity(64);
    out.push_str(prefix);
    out.extend(std::iter::repeat_n('0', 64 - prefix.len()));
    out
}

fn dependency_versions() -> BTreeMap<String, DependencyVersion> {
    let mut deps = BTreeMap::new();
    deps.insert(
        "contract_ts".to_owned(),
        DependencyVersion {
            version: "0.9.0".to_owned(),
            lock_sha256: hex_64("33"),
        },
    );
    deps.insert(
        "panel_schema".to_owned(),
        DependencyVersion {
            version: "1".to_owned(),
            lock_sha256: hex_64("44"),
        },
    );
    deps
}

fn dependency_versions_b() -> BTreeMap<String, DependencyVersion> {
    let mut deps = dependency_versions();
    deps.insert(
        "canvas_runtime".to_owned(),
        DependencyVersion {
            version: "2.1.0".to_owned(),
            lock_sha256: hex_64("55"),
        },
    );
    deps
}

fn plugin(
    plugin_id: &str,
    version: &str,
    digest_prefix: &str,
    permissions: Vec<&str>,
) -> PluginManifest {
    PluginManifest {
        plugin_id: plugin_id.to_owned(),
        version: version.to_owned(),
        sha256: hex_64(digest_prefix),
        declared_permissions: DeclaredPermissions {
            permissions: permissions
                .into_iter()
                .map(|permission| permission.to_owned())
                .collect(),
            egress_zone: EgressZone::ZeroEgress,
        },
        scope: InstallScope::UserPlugin,
    }
}

struct BuildSpec {
    generation_id: &'static str,
    build_kind: BuildKind,
    digest_prefix: &'static str,
    built_at_ms: i64,
    schema_min: u32,
    schema_max: u32,
    build_metadata_version: u64,
}

fn build_from_manifest(spec: BuildSpec, manifest: BuildManifest) -> PreparedBuild {
    let envelope = BuildEnvelope {
        generation_id: spec.generation_id.to_owned(),
        build_kind: spec.build_kind,
        built_at_ms: spec.built_at_ms,
        contract_version: guanxi_contract::CONTRACT_VERSION.to_owned(),
        db_schema_min: spec.schema_min,
        db_schema_max: spec.schema_max,
        build_metadata_version: spec.build_metadata_version,
        manifest,
    };
    let mut artifacts = BTreeMap::new();
    for part in ArtifactPart::ALL {
        let bytes = canonical_artifact_bytes(part, &envelope.manifest)
            .expect("canonical synthetic artifact");
        artifacts.insert(part, bytes);
    }
    PreparedBuild {
        digest_sha256: hex_64(spec.digest_prefix),
        envelope,
        artifacts,
    }
}

pub fn safe_build() -> PreparedBuild {
    let manifest = BuildManifest {
        theme: serde_json::json!({"id": "builtin-safe", "accent": "#4a5568"}),
        layout: serde_json::json!({
            "sidebar": "none",
            "panels": ["recovery_picker", "build_inspector"]
        }),
        ui_components: vec![
            "structured_panel.key_value".to_owned(),
            "structured_panel.action_button".to_owned(),
        ],
        features: vec![
            "profile_picker".to_owned(),
            "offline_build_verify".to_owned(),
        ],
        plugins: Vec::new(),
        dependency_versions: dependency_versions(),
        settings: serde_json::json!({"density": "compact", "language": "ru"}),
    };
    build_from_manifest(
        BuildSpec {
            generation_id: SAFE_ID,
            build_kind: BuildKind::BuiltinSafe,
            digest_prefix: "c3",
            built_at_ms: 1_766_313_600_000,
            schema_min: 1,
            schema_max: 3,
            build_metadata_version: 1,
        },
        manifest,
    )
}

pub fn build_a() -> PreparedBuild {
    let manifest = BuildManifest {
        theme: serde_json::json!({"id": "warm-paper-v1", "accent": "#2b6cb0"}),
        layout: serde_json::json!({"sidebar": "left", "panels": ["sessions", "tasks", "journal"]}),
        ui_components: vec![
            "structured_panel.card".to_owned(),
            "structured_panel.table".to_owned(),
            "structured_panel.key_value".to_owned(),
        ],
        features: vec!["task_timeline".to_owned(), "verifier_diff".to_owned()],
        plugins: vec![plugin(
            "plug.notes",
            "1.2.0",
            "11",
            vec!["notes.read", "notes.write"],
        )],
        dependency_versions: dependency_versions(),
        settings: serde_json::json!({"density": "compact", "language": "ru"}),
    };
    build_from_manifest(
        BuildSpec {
            generation_id: A_ID,
            build_kind: BuildKind::UserBuild,
            digest_prefix: "a1",
            built_at_ms: 1_766_400_000_000,
            schema_min: 2,
            schema_max: 3,
            build_metadata_version: 11,
        },
        manifest,
    )
}

pub fn build_b() -> PreparedBuild {
    let manifest = BuildManifest {
        theme: serde_json::json!({"id": "high-contrast-v2", "accent": "#dd6b20"}),
        layout: serde_json::json!({"sidebar": "left", "panels": ["sessions", "canvas", "tasks"]}),
        ui_components: vec![
            "structured_panel.card".to_owned(),
            "structured_panel.form".to_owned(),
        ],
        features: vec!["task_timeline".to_owned(), "custom_canvas".to_owned()],
        plugins: vec![
            plugin(
                "plug.notes",
                "1.2.0",
                "11",
                vec!["notes.read", "notes.write"],
            ),
            plugin("plug.canvas", "2.0.0", "22", vec!["canvas.render"]),
        ],
        dependency_versions: dependency_versions_b(),
        settings: serde_json::json!({"density": "comfortable", "language": "ru"}),
    };
    build_from_manifest(
        BuildSpec {
            generation_id: B_ID,
            build_kind: BuildKind::UserBuild,
            digest_prefix: "b2",
            built_at_ms: 1_766_486_400_000,
            schema_min: 3,
            schema_max: 3,
            build_metadata_version: 12,
        },
        manifest,
    )
}

pub fn revoked_build() -> PreparedBuild {
    let manifest = BuildManifest {
        theme: serde_json::json!({"id": "old-revoked", "accent": "#9b2c2c"}),
        layout: serde_json::json!({"sidebar": "left", "panels": ["sessions"]}),
        ui_components: vec!["structured_panel.card".to_owned()],
        features: vec!["legacy_panel".to_owned()],
        plugins: Vec::new(),
        dependency_versions: dependency_versions(),
        settings: serde_json::json!({"density": "compact", "language": "ru"}),
    };
    build_from_manifest(
        BuildSpec {
            generation_id: REVOKED_ID,
            build_kind: BuildKind::UserBuild,
            digest_prefix: "e5",
            built_at_ms: 1_766_450_000_000,
            schema_min: 3,
            schema_max: 3,
            build_metadata_version: 10,
        },
        manifest,
    )
}

pub fn incompatible_build() -> PreparedBuild {
    let manifest = BuildManifest {
        theme: serde_json::json!({"id": "future-schema", "accent": "#000000"}),
        layout: serde_json::json!({"sidebar": "left", "panels": ["sessions"]}),
        ui_components: vec!["structured_panel.card".to_owned()],
        features: vec!["future_feature".to_owned()],
        plugins: Vec::new(),
        dependency_versions: dependency_versions(),
        settings: serde_json::json!({"density": "compact", "language": "ru"}),
    };
    build_from_manifest(
        BuildSpec {
            generation_id: INCOMPATIBLE_ID,
            build_kind: BuildKind::UserBuild,
            digest_prefix: "f6",
            built_at_ms: 1_766_490_000_000,
            schema_min: 4,
            schema_max: 5,
            build_metadata_version: 13,
        },
        manifest,
    )
}

pub fn envelope_sha256(build: &PreparedBuild) -> String {
    canonical_envelope_sha256(&build.envelope).expect("canonical envelope digest")
}

#[derive(Clone)]
pub struct AuthoritySpec {
    pub index_version: u64,
    pub revoked: Vec<String>,
    pub global_revoked: Vec<String>,
    pub banned_plugin_ids: Vec<String>,
    pub banned_plugin_digests: Vec<String>,
}

impl Default for AuthoritySpec {
    fn default() -> Self {
        Self {
            index_version: INDEX_METADATA_VERSION,
            revoked: Vec::new(),
            global_revoked: Vec::new(),
            banned_plugin_ids: Vec::new(),
            banned_plugin_digests: Vec::new(),
        }
    }
}

pub fn authority_with(
    profile_id: &str,
    builds: &[&PreparedBuild],
    spec: AuthoritySpec,
) -> TrustedRecoveryAuthority {
    let pins: Vec<TrustedBuildPin> = builds
        .iter()
        .map(|build| {
            TrustedBuildPin::new(
                profile_id,
                build.envelope.generation_id.as_str(),
                build.digest_sha256.as_str(),
                envelope_sha256(build),
                build.envelope.build_metadata_version,
            )
            .expect("trusted synthetic pin")
        })
        .collect();
    TrustedRecoveryAuthority::new(
        spec.index_version,
        pins,
        spec.revoked,
        spec.global_revoked,
        spec.banned_plugin_ids,
        spec.banned_plugin_digests,
    )
    .expect("trusted synthetic authority")
}

pub fn base_authority(profile_id: &str, builds: &[&PreparedBuild]) -> TrustedRecoveryAuthority {
    authority_with(profile_id, builds, AuthoritySpec::default())
}

pub struct RestoreFixture {
    pub tmp: TempDirGuard,
    pub db_path: PathBuf,
    pub root: PathBuf,
    pub profile: ProfileId,
    pub owner: String,
    pub channel: TrustedChannel,
    pub key_byte: u8,
    pub safe: PreparedBuild,
    pub a: PreparedBuild,
    pub b: PreparedBuild,
    pub authority: TrustedRecoveryAuthority,
}

impl RestoreFixture {
    pub fn new(tag: &str) -> Self {
        init_zeroizing_allocator().expect("install zeroizing allocator");
        let tmp = TempDirGuard::new(tag);
        let db_path = tmp.join("profile.db");
        let root = tmp.path().to_path_buf();
        let profile = unique_profile("prof-alpha");
        let owner = OWNER.to_owned();
        let channel = TrustedChannel::new(profile.clone(), owner.clone()).expect("trusted channel");
        let safe = safe_build();
        let a = build_a();
        let b = build_b();
        let authority = base_authority(profile.as_str(), &[&safe, &a, &b]);
        Self {
            tmp,
            db_path,
            root,
            profile,
            owner,
            channel,
            key_byte: 0x5A,
            safe,
            a,
            b,
            authority,
        }
    }

    pub fn open_create(&self) -> ProfileStorage {
        open_create(&self.db_path, &self.profile, self.key_byte)
    }

    pub fn open_existing(&self) -> ProfileStorage {
        open_existing(&self.db_path, &self.profile, self.key_byte)
    }

    pub fn authority_with(&self, spec: AuthoritySpec) -> TrustedRecoveryAuthority {
        authority_with(self.profile.as_str(), &[&self.safe, &self.a, &self.b], spec)
    }
}

pub fn run_init(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    root: &Path,
    build: &PreparedBuild,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError> {
    store.with_transaction(|tx| init_tx(tx, channel, root, build, authority))
}

pub fn run_prepare(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    root: &Path,
    build: &PreparedBuild,
    authority: &TrustedRecoveryAuthority,
) -> Result<PreparedGeneration, StorageError> {
    store.with_transaction(|tx| prepare_tx(tx, channel, root, build, authority))
}

pub fn run_switch(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    root: &Path,
    request: &SwitchRequest,
    authority: &TrustedRecoveryAuthority,
) -> Result<RestoreState, StorageError> {
    store.with_transaction(|tx| switch_tx(tx, channel, root, request, authority))
}

pub fn run_state(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
) -> Result<RestoreState, StorageError> {
    store.with_transaction(|tx| state_tx(tx, channel))
}

pub fn run_check_epoch(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    generation_id: &str,
    epoch: u64,
) -> Result<(), StorageError> {
    store.with_transaction(|tx| check_epoch(generation_id, epoch, tx, channel))
}

fn check_epoch(
    generation_id: &str,
    epoch: u64,
    tx: &mut guanxid::storage::StorageTx<'_>,
    channel: &TrustedChannel,
) -> Result<(), StorageError> {
    guanxid::storage::restore::check_epoch_tx(tx, channel, generation_id, epoch)
}

pub fn run_boot_begin(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> Result<BootDecision, StorageError> {
    store.with_transaction(|tx| boot_begin_tx(tx, channel, root, authority))
}

pub fn run_confirm(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
    generation_id: &str,
    attempt_epoch: u64,
    attempt_sequence: u64,
) -> Result<RestoreState, StorageError> {
    store.with_transaction(|tx| {
        confirm_boot_tx(
            tx,
            channel,
            root,
            generation_id,
            attempt_epoch,
            attempt_sequence,
            authority,
        )
    })
}

pub fn run_load_confirmed(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> Result<VerifiedGeneration, StorageError> {
    store.with_transaction(|tx| load_confirmed_tx(tx, channel, root, authority))
}

pub fn boot_and_confirm(
    store: &mut ProfileStorage,
    channel: &TrustedChannel,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> (BootDecision, RestoreState) {
    let decision = run_boot_begin(store, channel, root, authority).expect("boot begin");
    let generation = decision.generation.as_ref().expect("boot generation");
    let generation_id = generation.generation_id().to_owned();
    let attempt_epoch = decision.attempt_epoch;
    let attempt_sequence = decision.attempt_sequence;
    assert!(
        !decision.admission_open,
        "boot decision must defer admission"
    );
    let state = run_confirm(
        store,
        channel,
        root,
        authority,
        &generation_id,
        attempt_epoch,
        attempt_sequence,
    )
    .expect("confirm boot attempt");
    (decision, state)
}

pub fn expect_code<T: std::fmt::Debug>(res: Result<T, StorageError>, code: &str) {
    let expected = format!("restore:{code}");
    match res {
        Err(StorageError::TransactionFailed(msg)) if msg == expected => {}
        other => panic!("expected {expected}, got {other:?}"),
    }
}

pub fn expect_profile_mismatch<T: std::fmt::Debug>(res: Result<T, StorageError>) {
    match res {
        Err(StorageError::ProfileMismatch) => {}
        other => panic!("expected ProfileMismatch, got {other:?}"),
    }
}

pub fn assert_artifacts(verified: &VerifiedGeneration, build: &PreparedBuild, epoch: u64) {
    assert_eq!(
        verified.generation_id(),
        build.envelope.generation_id.as_str()
    );
    assert_eq!(verified.generation_epoch(), epoch);
    assert_eq!(verified.build_digest_sha256(), build.digest_sha256.as_str());
    assert_eq!(verified.envelope_sha256(), envelope_sha256(build).as_str());
    assert_eq!(verified.artifact_count(), ArtifactPart::ALL.len());
    for part in ArtifactPart::ALL {
        let expected = build
            .artifacts
            .get(&part)
            .expect("prepared artifact must exist");
        let actual = verified
            .artifact(part)
            .unwrap_or_else(|| panic!("verified artifact {part} missing"));
        assert_eq!(actual, expected.as_slice(), "artifact {part} differs");
        assert_eq!(
            verified.artifact_sha256(part).expect("artifact digest"),
            to_lower_hex(&sha256_bytes(expected))
        );
    }
}

pub fn object_path(
    root: &Path,
    profile_id: &str,
    build: &PreparedBuild,
    part: ArtifactPart,
) -> PathBuf {
    let bytes = build
        .artifacts
        .get(&part)
        .expect("prepared artifact must exist");
    let digest = to_lower_hex(&sha256_bytes(bytes));
    root.join("restore-objects").join(profile_id).join(digest)
}

pub fn corrupt_object(root: &Path, profile_id: &str, build: &PreparedBuild, part: ArtifactPart) {
    let path = object_path(root, profile_id, build, part);
    fs::write(path, b"corrupted-synthetic-artifact").expect("corrupt synthetic object");
}

pub fn remove_object(root: &Path, profile_id: &str, build: &PreparedBuild, part: ArtifactPart) {
    let path = object_path(root, profile_id, build, part);
    fs::remove_file(path).expect("remove synthetic object");
}

pub fn seed_independent_state(store: &mut ProfileStorage) {
    store
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TABLE synthetic_emergency_block (
                    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
                    blocked INTEGER NOT NULL
                );",
                &[],
            )?;
            tx.execute(
                "INSERT INTO synthetic_emergency_block (singleton_id, blocked) VALUES (1, 1);",
                &[],
            )?;
            tx.execute(
                "CREATE TABLE synthetic_budget (
                    id INTEGER PRIMARY KEY,
                    reserved INTEGER NOT NULL,
                    settled INTEGER NOT NULL
                );",
                &[],
            )?;
            tx.execute(
                "INSERT INTO synthetic_budget (id, reserved, settled) VALUES (1, 12000, 5000);",
                &[],
            )?;
            tx.execute(
                "CREATE TABLE synthetic_outbox (
                    op_key TEXT PRIMARY KEY,
                    marker TEXT NOT NULL
                );",
                &[],
            )?;
            tx.execute(
                "INSERT INTO synthetic_outbox (op_key, marker)
                 VALUES ('op-email-01', 'potentially_dispatched');",
                &[],
            )?;
            tx.execute(
                "CREATE TABLE synthetic_audit (
                    id INTEGER PRIMARY KEY,
                    note TEXT NOT NULL
                );",
                &[],
            )?;
            tx.execute(
                "INSERT INTO synthetic_audit (id, note) VALUES (1, 'synthetic-audit-row');",
                &[],
            )?;
            Ok(())
        })
        .expect("seed independent synthetic tables");
}

pub fn assert_independent_state(store: &mut ProfileStorage) {
    let snapshot = store
        .with_transaction(|tx| {
            let blocked = tx.query_row(
                "SELECT blocked FROM synthetic_emergency_block WHERE singleton_id = 1;",
                &[],
            )?;
            let budget = tx.query_row(
                "SELECT reserved, settled FROM synthetic_budget WHERE id = 1;",
                &[],
            )?;
            let outbox = tx.query_row(
                "SELECT marker FROM synthetic_outbox WHERE op_key = 'op-email-01';",
                &[],
            )?;
            let audit = tx.query_row("SELECT note FROM synthetic_audit WHERE id = 1;", &[])?;
            Ok((
                blocked.get_i64(0)?,
                budget.get_i64(0)?,
                budget.get_i64(1)?,
                outbox.get_text(0)?.to_owned(),
                audit.get_text(0)?.to_owned(),
            ))
        })
        .expect("read independent synthetic tables");
    assert_eq!(
        snapshot,
        (
            1,
            12_000,
            5_000,
            "potentially_dispatched".to_owned(),
            "synthetic-audit-row".to_owned()
        )
    );
}

pub fn seed_receipt_table(store: &mut ProfileStorage) {
    store
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TABLE test_receipts (
                    operation_key TEXT PRIMARY KEY,
                    params_sig TEXT NOT NULL,
                    result_epoch INTEGER NOT NULL,
                    result_generation TEXT NOT NULL,
                    result TEXT NOT NULL
                );",
                &[],
            )?;
            Ok(())
        })
        .expect("create receipt witness table");
}

pub fn switch_request(expected: &str, expected_epoch: u64, target: &str) -> SwitchRequest {
    SwitchRequest {
        expected_generation_id: expected.to_owned(),
        expected_epoch,
        target_generation_id: target.to_owned(),
    }
}

fn crash_exit() -> ! {
    std::process::exit(CRASH_EXIT_CODE);
}

fn helper_arg(idx: usize) -> String {
    std::env::var(format!("{HELPER_ARG_PREFIX}{idx}"))
        .unwrap_or_else(|_| panic!("missing helper arg {idx}"))
}

fn insert_receipt(
    tx: &mut guanxid::storage::StorageTx<'_>,
    op_key: &str,
    expected_gen: &str,
    expected_epoch: u64,
    target_gen: &str,
    state: &RestoreState,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO test_receipts
            (operation_key, params_sig, result_epoch, result_generation, result)
         VALUES (?1, ?2, ?3, ?4, ?5);",
        &[
            SqlValue::Text(op_key.to_owned()),
            SqlValue::Text(format!("{expected_gen}|{expected_epoch}|{target_gen}")),
            SqlValue::Integer(i64::try_from(state.generation_epoch).expect("epoch fits i64")),
            SqlValue::Text(state.active_generation_id.clone()),
            SqlValue::Text(format!(
                "switched:{}@epoch={}",
                state.active_generation_id, state.generation_epoch
            )),
        ],
    )?;
    Ok(())
}

pub fn run_helper(mode: &str) {
    let db_path = PathBuf::from(helper_arg(0));
    let profile_id = ProfileId::new(helper_arg(1)).expect("helper profile id");
    let owner = helper_arg(2);
    let root = PathBuf::from(helper_arg(3));
    let key_byte: u8 = helper_arg(4).parse().expect("helper key byte");
    let channel = TrustedChannel::new(profile_id.clone(), owner).expect("helper channel");
    let safe = safe_build();
    let a = build_a();
    let b = build_b();
    let authority = base_authority(profile_id.as_str(), &[&safe, &a, &b]);

    match mode {
        "crash_after_prepare_before_commit" => {
            let mut store = open_existing(&db_path, &profile_id, key_byte);
            let _ = store.with_transaction(|tx| -> Result<(), StorageError> {
                prepare_tx(tx, &channel, &root, &a, &authority)?;
                crash_exit()
            });
        }
        "crash_before_commit_switch" | "crash_after_commit_switch" => {
            let expected_gen = helper_arg(5);
            let expected_epoch: u64 = helper_arg(6).parse().expect("helper expected epoch");
            let target_gen = helper_arg(7);
            let op_key = helper_arg(8);
            let mut store = open_existing(&db_path, &profile_id, key_byte);
            if mode == "crash_before_commit_switch" {
                let request = switch_request(&expected_gen, expected_epoch, &target_gen);
                let _ = store.with_transaction(|tx| -> Result<(), StorageError> {
                    let state = switch_tx(tx, &channel, &root, &request, &authority)?;
                    insert_receipt(
                        tx,
                        &op_key,
                        &expected_gen,
                        expected_epoch,
                        &target_gen,
                        &state,
                    )?;
                    crash_exit()
                });
            } else {
                let request = switch_request(&expected_gen, expected_epoch, &target_gen);
                store
                    .with_transaction(|tx| -> Result<(), StorageError> {
                        let state = switch_tx(tx, &channel, &root, &request, &authority)?;
                        insert_receipt(
                            tx,
                            &op_key,
                            &expected_gen,
                            expected_epoch,
                            &target_gen,
                            &state,
                        )?;
                        Ok(())
                    })
                    .expect("commit switch before response crash");
                crash_exit();
            }
        }
        "crash_at_boot_start" => {
            let mut store = open_existing(&db_path, &profile_id, key_byte);
            let _decision = store
                .with_transaction(|tx| boot_begin_tx(tx, &channel, &root, &authority))
                .expect("commit boot attempt marker");
            crash_exit();
        }
        other => panic!("unknown restore helper mode: {other}"),
    }
}
