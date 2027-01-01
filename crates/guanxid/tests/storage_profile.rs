//! Integration tests for `guanxid::storage` (`#32` / `#79` / `ADR-0007`).
//!
//! Uses only synthetic keys, temporary directories, and child invocations of this test binary
//! (no `sleep()` calls; deterministic pipe synchronization).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use guanxid::storage::{
    allocator_stats, init_zeroizing_allocator, OpenMode, ProfileId, ProfileResolver,
    ProfileStorage, ResolvedProfile, SqlValue, StorageConfig, StorageError, StorageKey,
    SynchronousMode,
};

const HELPER_ENV: &str = "GUANXI_STORAGE_TEST_HELPER";
const HELPER_TIMEOUT: Duration = Duration::from_secs(10);
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!("gx-st-{pid}-{seq}-{nanos:x}-{tag}"));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Self { path: dir },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create temp dir {}: {e}", dir.display()),
            }
        }
        panic!("exhausted temp dir attempts for {tag}");
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StaticResolver {
    path: PathBuf,
    key_bytes: Result<[u8; 32], String>,
}

impl StaticResolver {
    fn with_raw(path: PathBuf, byte: u8) -> Self {
        Self {
            path,
            key_bytes: Ok([byte; 32]),
        }
    }

    fn unavailable(path: PathBuf) -> Self {
        Self {
            path,
            key_bytes: Err("synthetic keychain locked".to_owned()),
        }
    }
}

impl ProfileResolver for StaticResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        let raw = self
            .key_bytes
            .as_ref()
            .map_err(|msg| StorageError::KeyUnavailable(msg.clone()))?;
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_raw_bytes(*raw)?,
        })
    }
}

struct PassphraseResolver {
    path: PathBuf,
    passphrase: Vec<u8>,
}

impl ProfileResolver for PassphraseResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_passphrase(self.passphrase.clone())?,
        })
    }
}

struct EmptyKeyResolver {
    path: PathBuf,
}

impl ProfileResolver for EmptyKeyResolver {
    fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
        Ok(ResolvedProfile {
            path: self.path.clone(),
            key: StorageKey::from_passphrase(Vec::new())?,
        })
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn file_bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn sidecar(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn scan_dir_for_marker(dir: &Path, marker: &[u8], skip_suffixes: &[&str]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if skip_suffixes.iter().any(|s| name.ends_with(s)) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let data = file_bytes(&path);
        if contains_subslice(&data, marker) {
            hits.push(path);
        }
    }
    hits
}

fn wait_for_line(child: &mut Child, expected: &str) {
    let stdout = child.stdout.take().expect("helper stdout piped");
    let expected = expected.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut seen = Vec::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = tx.send(Err(format!(
                        "helper stdout closed before {expected:?}; saw: {}",
                        seen.join(" | ")
                    )));
                    return;
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed == expected.as_str() {
                        let _ = tx.send(Ok(()));
                        let _ = std::io::copy(&mut reader, &mut std::io::sink());
                        return;
                    }
                    if !trimmed.is_empty() && seen.len() < 16 {
                        seen.push(trimmed.chars().take(120).collect::<String>());
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(format!(
                        "helper stdout read error before {expected:?}: {err}"
                    )));
                    return;
                }
            }
        }
    });
    rx.recv_timeout(HELPER_TIMEOUT)
        .expect("helper stdout timeout")
        .expect("helper readiness line");
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child still active")
    }

    fn kill_and_wait(mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait(mut self) -> std::process::ExitStatus {
        self.0
            .take()
            .expect("child still active")
            .wait()
            .expect("wait helper child")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn set_private_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn expect_open_err(res: Result<ProfileStorage, StorageError>, ctx: &str) -> StorageError {
    match res {
        Err(err) => err,
        Ok(store) => {
            let _ = store.close();
            panic!("expected open error ({ctx}), got Ok");
        }
    }
}

fn run_helper_child(
    mode: &str,
    args: &[&str],
    extra_temp_dir: Option<&Path>,
) -> (std::process::Output, Vec<u8>) {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "subprocess_helper_entry", "--nocapture"])
        .env(HELPER_ENV, mode);
    if let Some(dir) = extra_temp_dir {
        cmd.env("TMPDIR", dir)
            .env("SQLITE_TMPDIR", dir)
            .env("TEMP", dir)
            .env("TMP", dir);
    }
    for (idx, val) in args.iter().enumerate() {
        cmd.env(format!("GUANXI_ST_ARG_{idx}"), val);
    }
    let output = cmd.output().expect("spawn helper subprocess");
    let combined = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
    (output, combined)
}

/// Entrypoint used strictly when spawned by parent tests with `GUANXI_STORAGE_TEST_HELPER`.
#[test]
fn subprocess_helper_entry() {
    let Ok(mode) = std::env::var(HELPER_ENV) else {
        return;
    };
    let arg = |idx: usize| -> String {
        std::env::var(format!("GUANXI_ST_ARG_{idx}"))
            .unwrap_or_else(|_| panic!("missing GUANXI_ST_ARG_{idx}"))
    };
    let db_path = PathBuf::from(arg(0));
    let profile_id = ProfileId::new(arg(1)).expect("profile_id");
    let key_byte: u8 = arg(2).parse().expect("key_byte");
    let resolver = StaticResolver::with_raw(db_path.clone(), key_byte);

    match mode.as_str() {
        "hold_lock" => {
            let store = ProfileStorage::open(
                &resolver,
                profile_id,
                OpenMode::OpenExisting,
                StorageConfig::default(),
            )
            .expect("helper open_existing");
            println!("\nLOCK_HELD");
            let _ = std::io::stdout().flush();
            let mut buf = String::new();
            let _ = std::io::stdin().read_line(&mut buf);
            store.close().expect("helper close");
        }
        "try_open_expect_already_owned" => {
            let err = expect_open_err(
                ProfileStorage::open(
                    &resolver,
                    profile_id,
                    OpenMode::OpenExisting,
                    StorageConfig::default(),
                ),
                "second process must fail with AlreadyOwned",
            );
            assert_eq!(err, StorageError::AlreadyOwned);
            println!("GOT_ALREADY_OWNED");
        }
        "create_with_marker" => {
            let marker = arg(3);
            let cfg = StorageConfig {
                wal_autocheckpoint_pages: 100_000, // keep marker actively inside -wal
                ..StorageConfig::default()
            };
            let mut store = ProfileStorage::open(&resolver, profile_id, OpenMode::CreateNew, cfg)
                .expect("create encrypted");
            store
                .with_transaction(|tx| {
                    tx.execute(
                        "CREATE TABLE synthetic_items (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);",
                        &[],
                    )?;
                    tx.execute(
                        "INSERT INTO synthetic_items (id, payload) VALUES (1, ?1);",
                        &[SqlValue::Text(marker.clone())],
                    )?;
                    Ok(())
                })
                .expect("insert marker");
            assert!(
                !sidecar(&db_path, "-shm").exists(),
                "-shm must not exist in EXCLUSIVE WAL during CreateNew"
            );
            let wal_path = sidecar(&db_path, "-wal");
            assert!(wal_path.exists(), "active -wal expected during CreateNew");
            assert!(
                fs::metadata(&wal_path).expect("wal meta").len() > 0,
                "active -wal must be non-empty during CreateNew"
            );
            let parent = db_path.parent().expect("db parent dir");
            let hits_while_open = scan_dir_for_marker(parent, marker.as_bytes(), &[]);
            assert!(
                hits_while_open.is_empty(),
                "plaintext marker leaked into files while CreateNew WAL active: {hits_while_open:?}"
            );
            store.close().expect("close");
            println!("CREATE_MARKER_OK");
        }
        "reopen_read_marker" => {
            let expected_marker = arg(3);
            let cfg = StorageConfig {
                wal_autocheckpoint_pages: 100_000,
                ..StorageConfig::default()
            };
            let mut store =
                ProfileStorage::open(&resolver, profile_id, OpenMode::OpenExisting, cfg)
                    .expect("reopen with right key");
            assert!(
                !sidecar(&db_path, "-shm").exists(),
                "-shm must not exist immediately after reopen"
            );
            let info = store.build_info();
            assert_eq!(info.actual_locking_mode, "exclusive");
            assert_eq!(info.actual_journal_mode, "wal");
            assert_eq!(info.actual_temp_store, 2);
            assert_eq!(info.actual_synchronous, 2);
            assert_eq!(info.actual_cache_size, -i64::from(cfg.cache_size_kib));
            assert_eq!(info.actual_wal_autocheckpoint, 100_000);
            assert_eq!(info.actual_cipher_memory_security, 0);
            assert_eq!(info.actual_foreign_keys, 1);
            assert_eq!(info.actual_trusted_schema, 0);
            assert_eq!(info.attached_limit, 0);
            let got = store
                .with_transaction(|tx| {
                    let row =
                        tx.query_row("SELECT payload FROM synthetic_items WHERE id = 1;", &[])?;
                    tx.execute(
                        "INSERT INTO synthetic_items (id, payload) VALUES (2, ?1);",
                        &[SqlValue::Text(expected_marker.clone())],
                    )?;
                    Ok(row.get_text(0)?.to_owned())
                })
                .expect("read and write marker");
            assert_eq!(got, expected_marker);
            assert!(
                !sidecar(&db_path, "-shm").exists(),
                "-shm must not exist during active reopen read/write"
            );
            let wal_path = sidecar(&db_path, "-wal");
            assert!(
                wal_path.exists() && fs::metadata(&wal_path).expect("wal meta").len() > 0,
                "active -wal expected on reopen write"
            );
            let parent = db_path.parent().expect("db parent dir");
            let hits_while_open = scan_dir_for_marker(parent, expected_marker.as_bytes(), &[]);
            assert!(
                hits_while_open.is_empty(),
                "plaintext marker leaked into files while reopen WAL active: {hits_while_open:?}"
            );
            store.verify_integrity().expect("integrity");
            assert!(
                !sidecar(&db_path, "-shm").exists(),
                "-shm must not exist before close"
            );
            store.close().expect("close");
            println!("REOPEN_READ_OK");
        }
        "reopen_wrong_key" => {
            let err = expect_open_err(
                ProfileStorage::open(
                    &resolver,
                    profile_id,
                    OpenMode::OpenExisting,
                    StorageConfig::default(),
                ),
                "wrong key must fail",
            );
            assert_eq!(err, StorageError::WrongKeyOrNotEncrypted);
            println!("WRONG_KEY_DENIED");
        }
        "crash_before_commit" => {
            let marker = arg(3);
            let mut store = ProfileStorage::open(
                &resolver,
                profile_id,
                OpenMode::OpenExisting,
                StorageConfig::default(),
            )
            .expect("open before crash");
            let _ = store.with_transaction(|tx| {
                tx.execute(
                    "INSERT INTO synthetic_items (id, payload) VALUES (2, ?1);",
                    &[SqlValue::Text(marker.clone())],
                )?;
                println!("\nUNCOMMITTED_READY");
                let _ = std::io::stdout().flush();
                // Wait indefinitely until parent kills this process prior to COMMIT.
                let mut wait = String::new();
                let _ = std::io::stdin().read_line(&mut wait);
                Ok(())
            });
        }
        "crash_after_commit" => {
            let marker = arg(3);
            let mut store = ProfileStorage::open(
                &resolver,
                profile_id,
                OpenMode::OpenExisting,
                StorageConfig::default(),
            )
            .expect("open before crash");
            store
                .with_transaction(|tx| {
                    tx.execute(
                        "INSERT INTO synthetic_items (id, payload) VALUES (3, ?1);",
                        &[SqlValue::Text(marker.clone())],
                    )?;
                    Ok(())
                })
                .expect("commit before crash");
            println!("\nCOMMITTED_READY");
            let _ = std::io::stdout().flush();
            // Wait indefinitely until parent kills this process without graceful close().
            let mut wait = String::new();
            let _ = std::io::stdin().read_line(&mut wait);
            let _ = store;
        }
        other => panic!("unknown helper mode: {other}"),
    }
}

#[test]
fn open_create_reopen_rejects_all_failure_modes_without_mutating_existing_db() {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let tmp = TempDirGuard::new("modes");
    let pid = ProfileId::new("prof-alpha").unwrap();

    // 1. Missing DB on OpenExisting.
    let missing = tmp.join("missing.db");
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(missing.clone(), 0x11),
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "missing db",
        ),
        StorageError::DatabaseNotFound
    );
    assert!(!missing.exists());

    // 2. Empty and unavailable keys fail closed.
    let key_err_db = tmp.join("keyerr.db");
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &EmptyKeyResolver {
                    path: key_err_db.clone()
                },
                pid.clone(),
                OpenMode::CreateNew,
                StorageConfig::default(),
            ),
            "empty key",
        ),
        StorageError::EmptyKey
    );
    assert!(!key_err_db.exists());
    assert!(matches!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::unavailable(key_err_db.clone()),
                pid.clone(),
                OpenMode::CreateNew,
                StorageConfig::default(),
            ),
            "unavailable key",
        ),
        StorageError::KeyUnavailable(_)
    ));
    assert!(!key_err_db.exists());

    // 3. Plain SQLite database is rejected without modification.
    let plain_db = tmp.join("plain.db");
    {
        let conn = rusqlite::Connection::open(&plain_db).expect("create plain sqlite");
        conn.execute_batch("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('plain-marker');")
            .expect("populate plain sqlite");
    }
    set_private_mode(&plain_db);
    let plain_before = file_bytes(&plain_db);
    assert!(plain_before.starts_with(b"SQLite format 3\0"));
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(plain_db.clone(), 0x22),
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "plaintext db",
        ),
        StorageError::PlaintextDatabase
    );
    assert_eq!(file_bytes(&plain_db), plain_before);

    // 4. Foreign random file is rejected without modification.
    let foreign = tmp.join("foreign.bin");
    let foreign_bytes = vec![0xDEu8; 4096];
    fs::write(&foreign, &foreign_bytes).expect("write foreign file");
    set_private_mode(&foreign);
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(foreign.clone(), 0x33),
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "foreign file",
        ),
        StorageError::WrongKeyOrNotEncrypted
    );
    assert_eq!(file_bytes(&foreign), foreign_bytes);

    // 5. Symlink and directory are rejected as ForeignFile.
    let dir_target = tmp.join("dir.db");
    fs::create_dir(&dir_target).expect("mkdir");
    assert!(matches!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(dir_target, 0x33),
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "directory target",
        ),
        StorageError::ForeignFile(_)
    ));

    #[cfg(unix)]
    {
        let sym = tmp.join("sym.db");
        std::os::unix::fs::symlink(&plain_db, &sym).expect("symlink");
        assert!(matches!(
            expect_open_err(
                ProfileStorage::open(
                    &StaticResolver::with_raw(sym, 0x33),
                    pid.clone(),
                    OpenMode::OpenExisting,
                    StorageConfig::default(),
                ),
                "symlink target",
            ),
            StorageError::ForeignFile(_)
        ));
    }

    // 6. CreateNew creates encrypted profile DB; verify build_info & allocator stats.
    let db = tmp.join("profile.db");
    let cfg = StorageConfig {
        synchronous: SynchronousMode::Full,
        cache_size_kib: 1024,
        wal_autocheckpoint_pages: 64,
        schema_version: 2,
        busy_timeout_ms: 0,
    };
    let stats_before = allocator_stats();
    let mut store = ProfileStorage::open(
        &StaticResolver::with_raw(db.clone(), 0x44),
        pid.clone(),
        OpenMode::CreateNew,
        cfg,
    )
    .expect("create encrypted profile");
    let info = store.build_info().clone();
    assert!(!info.sqlcipher_version.is_empty());
    assert!(!info.sqlite_version.is_empty());
    assert!(!info.cipher_provider.is_empty());
    assert!(info.zeroizing_allocator_installed);
    assert_eq!(info.actual_locking_mode, "exclusive");
    assert_eq!(info.actual_journal_mode, "wal");
    assert_eq!(info.actual_temp_store, 2);
    assert_eq!(info.actual_synchronous, 2);
    assert_eq!(info.actual_cache_size, -1024);
    assert_eq!(info.actual_wal_autocheckpoint, 64);
    assert_eq!(info.actual_cipher_memory_security, 0);
    assert_eq!(info.actual_foreign_keys, 1);
    assert_eq!(info.actual_trusted_schema, 0);
    assert_eq!(info.attached_limit, 0);
    assert_eq!(info.schema_version, 2);
    assert!(!sidecar(&db, "-shm").exists());
    println!(
        "STORAGE_BUILD_INFO sqlcipher_version={} sqlite_version={} cipher_provider={} \
         actual_cipher_memory_security={} omit_memlock_in_compile_options={} \
         zeroizing_allocator_installed={} actual_locking_mode={} actual_journal_mode={} \
         actual_temp_store={} actual_synchronous={} actual_cache_size={} \
         actual_wal_autocheckpoint={} actual_page_size={} actual_foreign_keys={} \
         actual_trusted_schema={} attached_limit={} schema_version={} \
         mlock_measurement_status={} compile_options={:?}",
        info.sqlcipher_version,
        info.sqlite_version,
        info.cipher_provider,
        info.actual_cipher_memory_security,
        info.omit_memlock_in_compile_options,
        info.zeroizing_allocator_installed,
        info.actual_locking_mode,
        info.actual_journal_mode,
        info.actual_temp_store,
        info.actual_synchronous,
        info.actual_cache_size,
        info.actual_wal_autocheckpoint,
        info.actual_page_size,
        info.actual_foreign_keys,
        info.actual_trusted_schema,
        info.attached_limit,
        info.schema_version,
        info.mlock_measurement_status,
        info.compile_options,
    );

    // ATTACH, DETACH, PRAGMA, transaction statements, REINDEX, ANALYZE, load_extension,
    // metadata tampering, and TEMP shadowing of _guanxi_storage_meta must fail with SQLITE_AUTH.
    let attach_target = tmp.join("other.db");
    let attach_err = store
        .with_transaction(|tx| {
            tx.execute(
                "ATTACH DATABASE ?1 AS other;",
                &[SqlValue::Text(attach_target.to_string_lossy().into_owned())],
            )
        })
        .expect_err("ATTACH must be blocked");
    assert!(
        matches!(attach_err, StorageError::Database { code: 23, .. }),
        "expected SQLITE_AUTH for ATTACH, got {attach_err:?}"
    );
    assert!(!attach_target.exists());
    store
        .with_transaction(|tx| {
            tx.execute("CREATE TABLE index_subject (val TEXT UNIQUE);", &[])?;
            tx.execute("CREATE TEMP TABLE tmp_shadow (x INT);", &[])?;
            Ok(())
        })
        .expect("seed index and temp subjects");
    for forbidden in [
        "DETACH DATABASE main;",
        "PRAGMA locking_mode = NORMAL;",
        "BEGIN;",
        "COMMIT;",
        "ROLLBACK;",
        "SAVEPOINT forbidden_sp;",
        "RELEASE forbidden_sp;",
        "REINDEX sqlite_autoindex_index_subject_1;",
        "ANALYZE;",
        "DELETE FROM _guanxi_storage_meta;",
        "UPDATE _guanxi_storage_meta SET schema_version = 99;",
        "INSERT INTO _guanxi_storage_meta (singleton_id, profile_id, schema_version, created_at_ms) VALUES (2, 'x', 1, 0);",
        "ALTER TABLE _guanxi_storage_meta ADD COLUMN evil TEXT;",
        "DROP TABLE _guanxi_storage_meta;",
        "CREATE TEMP TABLE _guanxi_storage_meta (x INT);",
        "CREATE TEMP VIEW _guanxi_storage_meta AS SELECT 1;",
        "ALTER TABLE temp.tmp_shadow RENAME TO _guanxi_storage_meta;",
        "ALTER TABLE tmp_shadow RENAME TO _guanxi_storage_meta;",
    ] {
        let err = store
            .with_transaction(|tx| tx.execute(forbidden, &[]))
            .expect_err("forbidden SQL must be blocked");
        assert!(
            matches!(err, StorageError::Database { code: 23, .. }),
            "expected SQLITE_AUTH for {forbidden:?}, got {err:?}"
        );
    }
    store
        .with_transaction(|tx| tx.execute("DROP TABLE temp.tmp_shadow;", &[]))
        .expect("drop temp shadow fixture");
    let load_ext_err = store
        .with_transaction(|tx| tx.query_row("SELECT load_extension('nonexistent');", &[]))
        .expect_err("load_extension must be blocked");
    match &load_ext_err {
        StorageError::Database { code: 1 | 23, .. } => {}
        StorageError::TransactionFailed(msg) if msg == "sqlite wrapper error" => {}
        other => panic!("expected load_extension rejection without raw SQL, got {other:?}"),
    }
    let load_ext_display = load_ext_err.to_string();
    assert!(!load_ext_display.contains("nonexistent"));
    assert!(!load_ext_display.contains("load_extension"));
    let load_ext_debug = format!("{load_ext_err:?}");
    assert!(!load_ext_debug.contains("nonexistent"));
    assert!(!load_ext_debug.contains("load_extension"));
    let (meta_pid, meta_ver) = store
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT profile_id, schema_version FROM _guanxi_storage_meta;",
                &[],
            )?;
            Ok((row.get_text(0)?.to_owned(), row.get_i64(1)?))
        })
        .expect("read untouched metadata");
    assert_eq!(meta_pid, "prof-alpha");
    assert_eq!(meta_ver, 2);

    // CreateNew on existing DB fails closed.
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(db.clone(), 0x44),
                ProfileId::new("prof-other").unwrap(),
                OpenMode::CreateNew,
                cfg,
            ),
            "create_new on existing db",
        ),
        StorageError::DatabaseAlreadyExists
    );

    // Second in-process owner (same profile ID, same file with same or different ProfileId) fails closed.
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(db.clone(), 0x44),
                pid.clone(),
                OpenMode::OpenExisting,
                cfg,
            ),
            "second owner same profile and path",
        ),
        StorageError::AlreadyOwned
    );
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(db.clone(), 0x44),
                ProfileId::new("prof-other").unwrap(),
                OpenMode::OpenExisting,
                cfg,
            ),
            "second owner same file different profile_id",
        ),
        StorageError::AlreadyOwned
    );
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(tmp.join("different.db"), 0x44),
                pid.clone(),
                OpenMode::CreateNew,
                cfg,
            ),
            "second owner same profile different path",
        ),
        StorageError::AlreadyOwned
    );
    assert!(
        !tmp.join(".different.db.gxlock").exists(),
        "AlreadyOwned rejection must not leave an orphan .gxlock file"
    );

    store.verify_integrity().expect("integrity");
    store.close().expect("close");

    let stats_after = allocator_stats();
    assert!(stats_after.alloc_count > stats_before.alloc_count);
    assert!(stats_after.free_count > stats_before.free_count);
    assert!(stats_after.zeroed_bytes > stats_before.zeroed_bytes);

    let enc_snapshot = file_bytes(&db);
    assert!(!enc_snapshot.starts_with(b"SQLite format 3\0"));

    // 7. Wrong key fails without altering DB bytes.
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(db.clone(), 0x99),
                pid.clone(),
                OpenMode::OpenExisting,
                cfg,
            ),
            "wrong key",
        ),
        StorageError::WrongKeyOrNotEncrypted
    );
    assert_eq!(file_bytes(&db), enc_snapshot);

    // 8. Profile mismatch (substitution) fails without altering DB bytes.
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(db.clone(), 0x44),
                ProfileId::new("prof-impostor-open-reopen").unwrap(),
                OpenMode::OpenExisting,
                cfg,
            ),
            "profile mismatch",
        ),
        StorageError::ProfileMismatch
    );
    assert_eq!(file_bytes(&db), enc_snapshot);

    // 9. Incompatible schema version fails without altering DB bytes.
    let mut bad_cfg = cfg;
    bad_cfg.schema_version = 3;
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(db.clone(), 0x44),
                pid.clone(),
                OpenMode::OpenExisting,
                bad_cfg,
            ),
            "incompatible schema",
        ),
        StorageError::IncompatibleSchema {
            found: 2,
            expected: 3
        }
    );
    assert_eq!(file_bytes(&db), enc_snapshot);

    // 10. Group/world-accessible DB file, sidecars, hardlinks, and non-private/symlink parent dirs.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_db = tmp.join("loose.db");
        fs::write(&loose_db, &enc_snapshot).expect("write loose db");
        fs::set_permissions(&loose_db, fs::Permissions::from_mode(0o644)).expect("chmod loose db");
        assert!(matches!(
            expect_open_err(
                ProfileStorage::open(
                    &StaticResolver::with_raw(loose_db, 0x44),
                    pid.clone(),
                    OpenMode::OpenExisting,
                    cfg,
                ),
                "loose 0644 db",
            ),
            StorageError::ForeignFile(_)
        ));

        let badwal_db = tmp.join("badwal.db");
        fs::write(&badwal_db, &enc_snapshot).expect("write badwal db");
        set_private_mode(&badwal_db);
        let badwal = sidecar(&badwal_db, "-wal");
        fs::write(&badwal, [0u8; 32]).expect("write loose wal");
        fs::set_permissions(&badwal, fs::Permissions::from_mode(0o644)).expect("chmod loose wal");
        assert!(matches!(
            expect_open_err(
                ProfileStorage::open(
                    &StaticResolver::with_raw(badwal_db, 0x44),
                    pid.clone(),
                    OpenMode::OpenExisting,
                    cfg,
                ),
                "loose 0644 -wal",
            ),
            StorageError::ForeignFile(_)
        ));

        let badjournal_db = tmp.join("badjournal.db");
        fs::write(&badjournal_db, &enc_snapshot).expect("write badjournal db");
        set_private_mode(&badjournal_db);
        let badjournal = sidecar(&badjournal_db, "-journal");
        let badjournal_bytes = vec![0u8; 32];
        fs::write(&badjournal, &badjournal_bytes).expect("write loose journal");
        fs::set_permissions(&badjournal, fs::Permissions::from_mode(0o644))
            .expect("chmod loose journal");
        assert!(matches!(
            expect_open_err(
                ProfileStorage::open(
                    &StaticResolver::with_raw(badjournal_db.clone(), 0x44),
                    pid.clone(),
                    OpenMode::OpenExisting,
                    cfg,
                ),
                "loose 0644 -journal",
            ),
            StorageError::ForeignFile(_)
        ));
        assert_eq!(file_bytes(&badjournal_db), enc_snapshot);
        assert_eq!(file_bytes(&badjournal), badjournal_bytes);

        let hardlink_db = tmp.join("hardlink.db");
        let hardlink_alias = tmp.join("hardlink_alias.db");
        fs::write(&hardlink_db, &enc_snapshot).expect("write hardlink db");
        set_private_mode(&hardlink_db);
        fs::hard_link(&hardlink_db, &hardlink_alias).expect("hard_link");
        assert!(matches!(
            expect_open_err(
                ProfileStorage::open(
                    &StaticResolver::with_raw(hardlink_db.clone(), 0x44),
                    pid.clone(),
                    OpenMode::OpenExisting,
                    cfg,
                ),
                "hardlinked db (nlink > 1)",
            ),
            StorageError::ForeignFile(_)
        ));
        assert_eq!(file_bytes(&hardlink_db), enc_snapshot);
        fs::remove_file(&hardlink_alias).expect("remove hardlink alias");

        // Parent directory privacy: reject 0o755, 0o777, and symlinked parent directory.
        let priv_parent = tmp.join("priv_parent");
        fs::create_dir(&priv_parent).expect("mkdir priv_parent");
        fs::set_permissions(&priv_parent, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 priv_parent");
        let nested_db = priv_parent.join("nested.db");
        fs::write(&nested_db, &enc_snapshot).expect("write nested db");
        set_private_mode(&nested_db);

        let sym_parent = tmp.join("sym_parent");
        std::os::unix::fs::symlink(&priv_parent, &sym_parent).expect("symlink parent dir");
        for (label, target, open_mode) in [
            (
                "symlink parent CreateNew",
                sym_parent.join("new_via_sym.db"),
                OpenMode::CreateNew,
            ),
            (
                "symlink parent OpenExisting",
                sym_parent.join("nested.db"),
                OpenMode::OpenExisting,
            ),
        ] {
            assert!(matches!(
                expect_open_err(
                    ProfileStorage::open(
                        &StaticResolver::with_raw(target, 0x44),
                        pid.clone(),
                        open_mode,
                        cfg,
                    ),
                    label,
                ),
                StorageError::ForeignFile(_)
            ));
        }
        assert!(!priv_parent.join("new_via_sym.db").exists());
        assert_eq!(file_bytes(&nested_db), enc_snapshot);

        for mode_bits in [0o755u32, 0o777u32] {
            fs::set_permissions(&priv_parent, fs::Permissions::from_mode(mode_bits))
                .expect("chmod parent");
            let new_path = priv_parent.join(format!("new_{mode_bits:o}.db"));
            assert!(matches!(
                expect_open_err(
                    ProfileStorage::open(
                        &StaticResolver::with_raw(new_path.clone(), 0x44),
                        pid.clone(),
                        OpenMode::CreateNew,
                        cfg,
                    ),
                    "non-private parent CreateNew",
                ),
                StorageError::ForeignFile(_)
            ));
            assert!(!new_path.exists());
            assert!(matches!(
                expect_open_err(
                    ProfileStorage::open(
                        &StaticResolver::with_raw(nested_db.clone(), 0x44),
                        pid.clone(),
                        OpenMode::OpenExisting,
                        cfg,
                    ),
                    "non-private parent OpenExisting",
                ),
                StorageError::ForeignFile(_)
            ));
            assert_eq!(file_bytes(&nested_db), enc_snapshot);
        }
        fs::set_permissions(&priv_parent, fs::Permissions::from_mode(0o700))
            .expect("restore 0700 priv_parent");
        let restored = ProfileStorage::open(
            &StaticResolver::with_raw(nested_db, 0x44),
            pid.clone(),
            OpenMode::OpenExisting,
            cfg,
        )
        .expect("reopen after restoring 0700 parent");
        restored.close().expect("close restored");
    }

    // 11. Encrypted DELETE-mode DB (clean and with a 0600 -journal sidecar) fails closed without mutation.
    let del_db = tmp.join("delete_mode.db");
    {
        let conn = rusqlite::Connection::open(&del_db).expect("create delete-mode encrypted db");
        let raw_hex = "84".repeat(32);
        conn.execute_batch(&format!("PRAGMA key = \"x'{raw_hex}'\";"))
            .expect("key delete-mode db");
        let jm: String = conn
            .query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))
            .expect("set DELETE mode");
        assert!(jm.eq_ignore_ascii_case("delete"));
        conn.execute_batch("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('v1');")
            .expect("populate delete-mode db");
    }
    set_private_mode(&del_db);
    let del_before = file_bytes(&del_db);
    assert!(matches!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(del_db.clone(), 0x84),
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "clean encrypted DELETE-mode db",
        ),
        StorageError::ModeVerificationFailed {
            pragma: "journal_mode",
            ..
        }
    ));
    assert_eq!(file_bytes(&del_db), del_before);

    let del_journal = sidecar(&del_db, "-journal");
    let del_journal_bytes = vec![0x5Au8; 512];
    fs::write(&del_journal, &del_journal_bytes).expect("write private hot -journal fixture");
    set_private_mode(&del_journal);
    assert!(matches!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(del_db.clone(), 0x84),
                pid,
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "encrypted DELETE-mode db with 0600 -journal",
        ),
        StorageError::ModeVerificationFailed {
            pragma: "journal_mode",
            ..
        }
    ));
    assert_eq!(file_bytes(&del_db), del_before);
    assert_eq!(file_bytes(&del_journal), del_journal_bytes);
}

#[test]
fn second_process_owner_is_rejected_while_held() {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let tmp = TempDirGuard::new("xproc-lock");
    let db = tmp.join("locked.db");
    let pid = ProfileId::new("prof-lock").unwrap();

    let store = ProfileStorage::open(
        &StaticResolver::with_raw(db.clone(), 0x51),
        pid.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create");
    store.close().expect("close");

    let exe = std::env::current_exe().expect("current_exe");
    let mut holder = ChildGuard::new(
        Command::new(exe)
            .args(["--exact", "subprocess_helper_entry", "--nocapture"])
            .env(HELPER_ENV, "hold_lock")
            .env("GUANXI_ST_ARG_0", db.to_str().unwrap())
            .env("GUANXI_ST_ARG_1", pid.as_str())
            .env("GUANXI_ST_ARG_2", "81")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn holder"),
    );
    wait_for_line(holder.as_mut(), "LOCK_HELD");

    // Both in-process and separate-process open must fail with AlreadyOwned.
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(db.clone(), 0x51),
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "in-process open while child holds lock",
        ),
        StorageError::AlreadyOwned
    );
    let (second_out, _bytes) = run_helper_child(
        "try_open_expect_already_owned",
        &[db.to_str().unwrap(), pid.as_str(), "81"],
        None,
    );
    assert!(second_out.status.success(), "second helper should pass");
    assert!(String::from_utf8_lossy(&second_out.stdout).contains("GOT_ALREADY_OWNED"));

    if let Some(mut stdin) = holder.as_mut().stdin.take() {
        let _ = stdin.write_all(b"release\n");
    }
    let status = holder.wait();
    assert!(status.success());

    // After clean release, reopening succeeds.
    let reopened = ProfileStorage::open(
        &StaticResolver::with_raw(db, 0x51),
        pid,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen after release");
    reopened.close().expect("close");
}

#[test]
fn synthetic_marker_hidden_in_active_wal_and_after_restart_with_positive_control() {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let tmp = TempDirGuard::new("marker");
    let db = tmp.join("secret.db");
    let pid = ProfileId::new("prof-marker").unwrap();
    let marker = "SYNTH_MARKER_GX79_9F3A7C1E_DO_NOT_LEAK";
    let marker_bytes = marker.as_bytes();

    // Positive control: plaintext SQLite file containing the exact marker MUST be detected.
    let control_tmp = TempDirGuard::new("ctrl");
    let control_db = control_tmp.join("plain_control.db");
    {
        let conn = rusqlite::Connection::open(&control_db).expect("open plain control");
        conn.execute_batch("CREATE TABLE c (payload TEXT);")
            .unwrap();
        conn.execute("INSERT INTO c (payload) VALUES (?1);", [marker])
            .unwrap();
    }
    let control_hits = scan_dir_for_marker(control_tmp.path(), marker_bytes, &[]);
    assert_eq!(
        control_hits,
        vec![control_db],
        "positive control must detect plaintext synthetic marker"
    );

    // Create encrypted DB in an isolated subprocess with TMPDIR/SQLITE_TMPDIR redirected,
    // verifying no -shm, active non-empty -wal, empty temp dir, and zero marker/key log leaks.
    let create_tmp = TempDirGuard::new("create-tmp");
    let raw_key_hex_ok = "62".repeat(32);
    let raw_key_hex_bad = "63".repeat(32);
    let (create_out, create_combined) = run_helper_child(
        "create_with_marker",
        &[db.to_str().unwrap(), pid.as_str(), "98", marker],
        Some(create_tmp.path()),
    );
    assert!(
        create_out.status.success(),
        "create_with_marker failed: {}",
        String::from_utf8_lossy(&create_combined)
    );
    assert!(String::from_utf8_lossy(&create_out.stdout).contains("CREATE_MARKER_OK"));
    assert!(!contains_subslice(&create_combined, marker_bytes));
    assert!(!contains_subslice(
        &create_combined,
        raw_key_hex_ok.as_bytes()
    ));
    assert!(
        fs::read_dir(create_tmp.path())
            .expect("read create_tmp")
            .next()
            .is_none(),
        "unexpected temp files written outside profile dir during CreateNew"
    );
    assert!(
        scan_dir_for_marker(tmp.path(), marker_bytes, &[]).is_empty(),
        "plaintext marker leaked into files after CreateNew close"
    );
    assert!(!sidecar(&db, "-shm").exists());

    // Restart process: right key reads/writes marker with no -shm; wrong key is denied;
    // no logs leak marker or hex keys, and no temp files appear outside the profile dir.
    let helper_tmp = TempDirGuard::new("helper-tmp");
    let (ok_out, ok_combined) = run_helper_child(
        "reopen_read_marker",
        &[db.to_str().unwrap(), pid.as_str(), "98", marker],
        Some(helper_tmp.path()),
    );
    assert!(
        ok_out.status.success(),
        "reopen_read_marker failed: {}",
        String::from_utf8_lossy(&ok_combined)
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("REOPEN_READ_OK"));
    assert!(!contains_subslice(&ok_combined, marker_bytes));
    assert!(!contains_subslice(&ok_combined, raw_key_hex_ok.as_bytes()));
    assert!(
        scan_dir_for_marker(tmp.path(), marker_bytes, &[]).is_empty(),
        "plaintext marker leaked after reopen write"
    );

    let (bad_out, bad_combined) = run_helper_child(
        "reopen_wrong_key",
        &[db.to_str().unwrap(), pid.as_str(), "99"],
        Some(helper_tmp.path()),
    );
    assert!(bad_out.status.success(), "reopen_wrong_key failed");
    assert!(String::from_utf8_lossy(&bad_out.stdout).contains("WRONG_KEY_DENIED"));
    assert!(!contains_subslice(&bad_combined, marker_bytes));
    assert!(!contains_subslice(&bad_combined, raw_key_hex_ok.as_bytes()));
    assert!(!contains_subslice(
        &bad_combined,
        raw_key_hex_bad.as_bytes()
    ));
    assert!(
        fs::read_dir(helper_tmp.path())
            .expect("read helper_tmp")
            .next()
            .is_none(),
        "unexpected temp files written outside profile dir"
    );
    assert!(!sidecar(&db, "-shm").exists());
}

#[test]
fn process_kill_before_and_after_commit_and_corrupted_copy_check() {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let tmp = TempDirGuard::new("crash");
    let db = tmp.join("crash.db");
    let pid = ProfileId::new("prof-crash").unwrap();

    let mut store = ProfileStorage::open(
        &StaticResolver::with_raw(db.clone(), 0x73),
        pid.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create");
    store
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TABLE synthetic_items (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);",
                &[],
            )?;
            tx.execute(
                "INSERT INTO synthetic_items (id, payload) VALUES (1, 'baseline');",
                &[],
            )?;
            Ok(())
        })
        .expect("seed baseline");
    store.close().expect("close");

    // 1. Kill process BEFORE COMMIT.
    let exe = std::env::current_exe().expect("current_exe");
    let mut before_child = ChildGuard::new(
        Command::new(&exe)
            .args(["--exact", "subprocess_helper_entry", "--nocapture"])
            .env(HELPER_ENV, "crash_before_commit")
            .env("GUANXI_ST_ARG_0", db.to_str().unwrap())
            .env("GUANXI_ST_ARG_1", pid.as_str())
            .env("GUANXI_ST_ARG_2", "115")
            .env("GUANXI_ST_ARG_3", "UNCOMMITTED_ROW")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn crash_before_commit"),
    );
    wait_for_line(before_child.as_mut(), "UNCOMMITTED_READY");
    before_child.kill_and_wait();

    {
        let mut reopened = ProfileStorage::open(
            &StaticResolver::with_raw(db.clone(), 0x73),
            pid.clone(),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        )
        .expect("reopen after kill before commit");
        reopened
            .verify_integrity()
            .expect("integrity after rollback");
        let count = reopened
            .with_transaction(|tx| {
                let row = tx.query_row("SELECT count(*) FROM synthetic_items;", &[])?;
                row.get_i64(0)
            })
            .expect("count");
        assert_eq!(count, 1, "uncommitted row must not survive kill");
        reopened.close().expect("close");
    }

    // 2. Kill process AFTER COMMIT (before graceful close).
    let mut after_child = ChildGuard::new(
        Command::new(&exe)
            .args(["--exact", "subprocess_helper_entry", "--nocapture"])
            .env(HELPER_ENV, "crash_after_commit")
            .env("GUANXI_ST_ARG_0", db.to_str().unwrap())
            .env("GUANXI_ST_ARG_1", pid.as_str())
            .env("GUANXI_ST_ARG_2", "115")
            .env("GUANXI_ST_ARG_3", "COMMITTED_ROW")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn crash_after_commit"),
    );
    wait_for_line(after_child.as_mut(), "COMMITTED_READY");
    after_child.kill_and_wait();

    // Failed OpenExisting (ProfileMismatch / IncompatibleSchema) with an active uncheckpointed
    // -wal must leave both the main DB and -wal byte-for-byte intact (no checkpoint on close).
    {
        let wal_path = sidecar(&db, "-wal");
        assert!(
            wal_path.exists(),
            "uncheckpointed -wal expected after SIGKILL"
        );
        let db_before_reject = file_bytes(&db);
        let wal_before_reject = file_bytes(&wal_path);
        assert!(
            !wal_before_reject.is_empty(),
            "uncheckpointed -wal must be non-empty"
        );
        assert_eq!(
            expect_open_err(
                ProfileStorage::open(
                    &StaticResolver::with_raw(db.clone(), 0x73),
                    ProfileId::new("prof-impostor-crash-commit").unwrap(),
                    OpenMode::OpenExisting,
                    StorageConfig::default(),
                ),
                "profile mismatch with active -wal",
            ),
            StorageError::ProfileMismatch
        );
        assert_eq!(file_bytes(&db), db_before_reject);
        assert!(
            wal_path.exists(),
            "-wal must survive ProfileMismatch rejection"
        );
        assert_eq!(file_bytes(&wal_path), wal_before_reject);

        let bad_schema_cfg = StorageConfig {
            schema_version: 99,
            ..StorageConfig::default()
        };
        assert_eq!(
            expect_open_err(
                ProfileStorage::open(
                    &StaticResolver::with_raw(db.clone(), 0x73),
                    pid.clone(),
                    OpenMode::OpenExisting,
                    bad_schema_cfg,
                ),
                "incompatible schema with active -wal",
            ),
            StorageError::IncompatibleSchema {
                found: 1,
                expected: 99,
            }
        );
        assert_eq!(file_bytes(&db), db_before_reject);
        assert!(
            wal_path.exists(),
            "-wal must survive IncompatibleSchema rejection"
        );
        assert_eq!(file_bytes(&wal_path), wal_before_reject);
    }

    {
        let mut reopened = ProfileStorage::open(
            &StaticResolver::with_raw(db.clone(), 0x73),
            pid.clone(),
            OpenMode::OpenExisting,
            StorageConfig::default(),
        )
        .expect("reopen after kill after commit");
        reopened
            .verify_integrity()
            .expect("integrity after commit kill");
        let val = reopened
            .with_transaction(|tx| {
                let row = tx.query_row("SELECT payload FROM synthetic_items WHERE id = 3;", &[])?;
                Ok(row.get_text(0)?.to_owned())
            })
            .expect("read committed row");
        assert_eq!(val, "COMMITTED_ROW");
        reopened.close().expect("close");
    }

    // 3. Corrupt a COPY of the DB; verify original stays byte-for-byte identical.
    let orig_bytes = file_bytes(&db);
    let copy_db = tmp.join("corrupted_copy.db");
    let mut copy_bytes = orig_bytes.clone();
    assert!(
        copy_bytes.len() >= 4096,
        "expected at least one encrypted page"
    );
    // Flip a byte inside the last encrypted page (64 bytes before EOF).
    let target_idx = copy_bytes.len().saturating_sub(64);
    copy_bytes[target_idx] ^= 0xFF;
    let mut f = File::create(&copy_db).expect("create copy");
    f.write_all(&copy_bytes).expect("write corrupted copy");
    f.sync_all().expect("sync corrupted copy");
    drop(f);
    set_private_mode(&copy_db);

    let copy_res = ProfileStorage::open(
        &StaticResolver::with_raw(copy_db, 0x73),
        pid.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    );
    match copy_res {
        Err(StorageError::WrongKeyOrNotEncrypted)
        | Err(StorageError::IntegrityCheckFailed { .. }) => {}
        Err(other) => panic!("unexpected error on corrupted copy: {other:?}"),
        Ok(opened) => {
            assert!(
                opened.verify_integrity().is_err(),
                "corrupted copy must fail verify_integrity()"
            );
            let _ = opened.close();
        }
    }
    assert_eq!(
        file_bytes(&db),
        orig_bytes,
        "original DB must stay unchanged"
    );

    // Reopen original to confirm it remains healthy.
    let orig_reopen = ProfileStorage::open(
        &StaticResolver::with_raw(db, 0x73),
        pid,
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("original healthy");
    orig_reopen.verify_integrity().expect("original integrity");
    orig_reopen.close().expect("close");
}

#[test]
fn passphrase_open_reopen_and_raw_literal_rejection() {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let tmp = TempDirGuard::new("passphrase");
    let db = tmp.join("pass.db");
    let pid = ProfileId::new("prof-pass").unwrap();
    let pass = b"synthetic-passphrase-gx79";

    let mut store = ProfileStorage::open(
        &PassphraseResolver {
            path: db.clone(),
            passphrase: pass.to_vec(),
        },
        pid.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create with passphrase");
    store
        .with_transaction(|tx| {
            tx.execute(
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);",
                &[],
            )?;
            tx.execute("INSERT INTO notes (id, body) VALUES (1, 'pass-ok');", &[])?;
            Ok(())
        })
        .expect("insert passphrase row");
    store.close().expect("close passphrase db");

    // Reopen using from_passphrase_slice succeeds and reads back the committed row.
    struct SlicePassResolver {
        path: PathBuf,
        pass: &'static [u8],
    }
    impl ProfileResolver for SlicePassResolver {
        fn resolve(&self, _profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError> {
            Ok(ResolvedProfile {
                path: self.path.clone(),
                key: StorageKey::from_passphrase_slice(self.pass)?,
            })
        }
    }
    let mut reopened = ProfileStorage::open(
        &SlicePassResolver {
            path: db.clone(),
            pass,
        },
        pid.clone(),
        OpenMode::OpenExisting,
        StorageConfig::default(),
    )
    .expect("reopen with passphrase slice");
    reopened.verify_integrity().expect("integrity");
    let body = reopened
        .with_transaction(|tx| {
            let row = tx.query_row("SELECT body FROM notes WHERE id = 1;", &[])?;
            Ok(row.get_text(0)?.to_owned())
        })
        .expect("read row");
    assert_eq!(body, "pass-ok");
    reopened.close().expect("close reopened passphrase db");

    // Wrong passphrase fails closed without mutating DB bytes.
    let before = file_bytes(&db);
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &PassphraseResolver {
                    path: db.clone(),
                    passphrase: b"wrong-passphrase-gx79".to_vec(),
                },
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "wrong passphrase",
        ),
        StorageError::WrongKeyOrNotEncrypted
    );
    assert_eq!(file_bytes(&db), before);

    // All-zero passphrase fails closed.
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &PassphraseResolver {
                    path: db.clone(),
                    passphrase: vec![0u8; 32],
                },
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "all-zero passphrase",
        ),
        StorageError::EmptyKey
    );

    // Raw-key DB must NOT be openable by passing x'<64-hex>' as a passphrase.
    let raw_db = tmp.join("raw_target.db");
    let raw_pid = ProfileId::new("prof-raw-target").unwrap();
    let raw_store = ProfileStorage::open(
        &StaticResolver::with_raw(raw_db.clone(), 0x5A),
        raw_pid.clone(),
        OpenMode::CreateNew,
        StorageConfig::default(),
    )
    .expect("create raw-key db");
    raw_store.close().expect("close raw-key db");
    let raw_before = file_bytes(&raw_db);
    let raw_literal = format!("x'{}'", "5a".repeat(32)).into_bytes();
    assert!(matches!(
        expect_open_err(
            ProfileStorage::open(
                &PassphraseResolver {
                    path: raw_db.clone(),
                    passphrase: raw_literal,
                },
                raw_pid,
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "raw-key literal via passphrase",
        ),
        StorageError::InvalidKey(_)
    ));
    assert_eq!(file_bytes(&raw_db), raw_before);
}

#[test]
fn open_existing_during_create_new_window_returns_already_owned() {
    init_zeroizing_allocator().expect("install zeroizing allocator");
    let tmp = TempDirGuard::new("create-race");

    // 1. Deterministic simulation: 0-byte 0600 DB file + sibling .gxlock held by a creator
    //    between create_new_private_file and wal_checkpoint must yield AlreadyOwned.
    let racing_db = tmp.join("racing.db");
    let racing_lock = tmp.join(".racing.db.gxlock");
    let pid = ProfileId::new("prof-race").unwrap();
    fs::write(&racing_db, b"").expect("create empty db placeholder");
    set_private_mode(&racing_db);
    let mut lock_opts = OpenOptions::new();
    lock_opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_opts.mode(0o600);
    }
    let lock_file = lock_opts.open(&racing_lock).expect("create .gxlock");
    lock_file.try_lock().expect("hold simulated creator lock");

    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(racing_db.clone(), 0x77),
                pid.clone(),
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "OpenExisting while creator holds .gxlock on 0-byte file",
        ),
        StorageError::AlreadyOwned
    );
    drop(lock_file);

    // Once the lock is released without initialization, the empty file is rejected as ForeignFile.
    assert_eq!(
        expect_open_err(
            ProfileStorage::open(
                &StaticResolver::with_raw(racing_db, 0x77),
                pid,
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ),
            "OpenExisting on unowned 0-byte file",
        ),
        StorageError::ForeignFile("database file is empty")
    );

    // 2. Concurrent Barrier-synchronized CreateNew vs OpenExisting across 16 fresh files.
    for iter in 0..16u32 {
        let iter_db = tmp.join(&format!("concurrent_{iter}.db"));
        let iter_pid = ProfileId::new(format!("prof-race-{iter}")).unwrap();
        let barrier = Arc::new(Barrier::new(2));

        let c_db = iter_db.clone();
        let c_pid = iter_pid.clone();
        let c_bar = Arc::clone(&barrier);
        let creator = thread::spawn(move || {
            c_bar.wait();
            let store = ProfileStorage::open(
                &StaticResolver::with_raw(c_db, 0x78),
                c_pid,
                OpenMode::CreateNew,
                StorageConfig::default(),
            )
            .expect("creator CreateNew");
            store.close().expect("creator close");
        });

        let o_bar = Arc::clone(&barrier);
        let opener = thread::spawn(move || {
            o_bar.wait();
            match ProfileStorage::open(
                &StaticResolver::with_raw(iter_db, 0x78),
                iter_pid,
                OpenMode::OpenExisting,
                StorageConfig::default(),
            ) {
                Ok(store) => {
                    store.close().expect("opener close");
                }
                Err(StorageError::AlreadyOwned) | Err(StorageError::DatabaseNotFound) => {}
                Err(other) => {
                    panic!("unexpected OpenExisting race outcome at iter {iter}: {other:?}")
                }
            }
        });

        creator.join().expect("creator thread");
        opener.join().expect("opener thread");
    }
}
