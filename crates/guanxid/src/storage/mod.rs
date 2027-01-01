//! Single-owner encrypted local SQLCipher storage for `guanxid` (`#32` / `#79` / `ADR-0007`).
//!
//! # Guarantees and boundaries
//! - One owner and one SQLite/SQLCipher `Connection` per profile file (never exposed publicly
//!   and never shared with `guanxi-dendrem` or analytics).
//! - Single-file ACID transactions (`TransactionBehavior::Immediate`, `SQLITE_LIMIT_ATTACHED = 0`).
//! - Strict open sequence: zeroizing allocator (without `mlock`) -> resolver path/key check ->
//!   target identity check -> in-process + OS advisory owner lock -> locked file/plaintext/sidecar
//!   check -> codec check -> connection hardening -> `sqlite3_key` (no logging) ->
//!   `cipher_memory_security == 0` -> `locking_mode = EXCLUSIVE` strictly before WAL / first DB
//!   read -> `temp_store = MEMORY`, durability, cache, FK -> authenticated read probe ->
//!   `journal_mode == WAL` -> metadata (`profile_id`, `schema_version`) verification ->
//!   `wal_checkpoint(PASSIVE)` (for `CreateNew`) -> 16-byte non-plaintext header check -> read-back
//!   of actual PRAGMAs.
//! - Does **not** enable `cipher_memory_security = ON`, does **not** fall back to plaintext
//!   SQLite or mock storage on error, and does **not** reset existing databases.
//! - Internal `guanxid` boundary only: never pass `ProfileStorage` or `StorageTx` across IPC,
//!   to agents, or to `guanxi-dendrem`. Inside [`ProfileStorage::with_transaction`], a
//!   `sqlite3_set_authorizer` guard denies `ATTACH`, `DETACH`, `PRAGMA`, `BEGIN`/`COMMIT`/
//!   `ROLLBACK`/`SAVEPOINT`/`RELEASE`, `REINDEX`, `ANALYZE`, `load_extension`, mutations to
//!   `_guanxi_storage_meta`, and `TEMP` table/view/trigger/index shadowing of
//!   `_guanxi_storage_meta`.
//! - SQLite's `sqlite3_open_v2` does not expose `O_NOFOLLOW`; on Unix the immediate parent
//!   directory must be a non-symlink directory owned by `euid` with `(mode & 0o077) == 0`,
//!   and `lstat` before/after open plus `(dev, ino)` verification mitigates swaps inside it.

mod allocator;
pub mod atomic;
pub mod budgets;
pub mod dispatch;
pub(crate) mod finalgate;
pub mod grants;
mod guard;
mod key;
pub mod restore;
pub mod trust;
mod writer;

use std::ffi::{c_char, c_int, CStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::types::{Assign, ValueRef};
use rusqlite::{
    ffi, params_from_iter, Connection, ErrorCode, OpenFlags, ToSql, Transaction,
    TransactionBehavior,
};

pub use self::allocator::{
    allocator_stats, init_zeroizing_allocator, is_zeroizing_allocator_installed, AllocatorStats,
};
pub use self::key::{
    OpenMode, ProfileId, ProfileResolver, ResolvedProfile, StorageBuildInfo, StorageConfig,
    StorageError, StorageKey, SynchronousMode, DEFAULT_CACHE_SIZE_KIB, DEFAULT_SCHEMA_VERSION,
    DEFAULT_WAL_AUTOCHECKPOINT_PAGES, MAX_PROFILE_ID_LEN, MIN_CACHE_SIZE_KIB,
};
pub use self::writer::{
    AdmissionGate, AdmissionGateSnapshot, AdmissionPermit, CancelReason, CancelResult,
    ClassMetricsSnapshot, CoalesceKey, CoalescePolicy, GatePhase, OperationKey, OrderingKey,
    PreAdmissionMetrics, ProfileTxHandler, ProfileWriter, QueueError, QueueMetricsSnapshot,
    SourceId, SubmitHandle, SubmitOutcome, UncertaintyReason, WorkClass, WorkSpec, WriterCommand,
    WriterConfig, WriterHandle, DEFAULT_BACKGROUND_MAX_BYTES, DEFAULT_BACKGROUND_MAX_COMMANDS,
    DEFAULT_CONTROL_RESERVE_BYTES, DEFAULT_CONTROL_RESERVE_COMMANDS,
    DEFAULT_DELIVERY_ASSIGN_MAX_BYTES, DEFAULT_DELIVERY_ASSIGN_MAX_COMMANDS,
    DEFAULT_MAX_PENDING_WAITERS, DEFAULT_MAX_SOURCES, DEFAULT_METRICS_WINDOW_SAMPLES,
    DEFAULT_NEW_COMMAND_MAX_BYTES, DEFAULT_NEW_COMMAND_MAX_COMMANDS, DEFAULT_NORMAL_MAX_BYTES,
    DEFAULT_NORMAL_MAX_COMMANDS, DEFAULT_PER_SOURCE_CONTROL_MAX_BYTES,
    DEFAULT_PER_SOURCE_CONTROL_MAX_COMMANDS, DEFAULT_PER_SOURCE_NORMAL_MAX_BYTES,
    DEFAULT_PER_SOURCE_NORMAL_MAX_COMMANDS, DEFAULT_PER_SOURCE_SETTLEMENT_MAX_BYTES,
    DEFAULT_PER_SOURCE_SETTLEMENT_MAX_COMMANDS, DEFAULT_SETTLEMENT_RESERVE_BYTES,
    DEFAULT_SETTLEMENT_RESERVE_COMMANDS, ENTRY_OVERHEAD_BYTES, MAX_WRITER_ID_LEN,
    WAITER_SLOT_BYTES, WORK_CLASS_COUNT,
};

use self::guard::{ensure_private_parent_dir, sidecar_path, OwnerGuard};
#[cfg(unix)]
use self::guard::{verify_private_unix_dir_meta, verify_private_unix_meta};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const SQLITE_PLAIN_HEADER: &[u8; 16] = b"SQLite format 3\0";
const META_TABLE_NAME: &str = "_guanxi_storage_meta";
const MLOCK_STATUS_UNMEASURED: &str = "unmeasured_in_process_use_bench_storage_mlock_probe";

/// Typed parameter/column value crossing [`StorageTx`] without exposing `rusqlite` types.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl ToSql for SqlValue {
    fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
        let v = match self {
            Self::Null => ValueRef::Null,
            Self::Integer(n) => ValueRef::Integer(*n),
            Self::Real(x) => ValueRef::Real(*x),
            Self::Text(s) => ValueRef::Text(s.as_bytes()),
            Self::Blob(b) => ValueRef::Blob(b.as_slice()),
        };
        v.to_sql(a)
    }
}

impl SqlValue {
    fn from_value_ref(v: ValueRef<'_>) -> Result<Self, StorageError> {
        match v {
            ValueRef::Null => Ok(Self::Null),
            ValueRef::Integer(n) => Ok(Self::Integer(n)),
            ValueRef::Real(x) => Ok(Self::Real(x)),
            ValueRef::Text(bytes) => {
                let s =
                    std::str::from_utf8(bytes).map_err(|_| StorageError::IntegrityCheckFailed {
                        detail: "non-UTF8 text column".to_owned(),
                    })?;
                Ok(Self::Text(s.to_owned()))
            }
            ValueRef::Blob(bytes) => Ok(Self::Blob(bytes.to_vec())),
        }
    }
}

/// Owned row snapshot returned from [`StorageTx`] queries.
#[derive(Debug, Clone, PartialEq)]
pub struct SqlRow {
    values: Vec<SqlValue>,
}

impl SqlRow {
    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn get(&self, idx: usize) -> Option<&SqlValue> {
        self.values.get(idx)
    }

    pub fn get_i64(&self, idx: usize) -> Result<i64, StorageError> {
        match self.values.get(idx) {
            Some(SqlValue::Integer(n)) => Ok(*n),
            _ => Err(StorageError::TransactionFailed(format!(
                "column {idx} is not an integer"
            ))),
        }
    }

    pub fn get_text(&self, idx: usize) -> Result<&str, StorageError> {
        match self.values.get(idx) {
            Some(SqlValue::Text(s)) => Ok(s.as_str()),
            _ => Err(StorageError::TransactionFailed(format!(
                "column {idx} is not text"
            ))),
        }
    }
}

/// Exclusive single-file write transaction handle passed into [`ProfileStorage::with_transaction`].
///
/// Does not expose the underlying SQLite connection. A SQLite authorizer installed for the
/// callback blocks `ATTACH`, `DETACH`, `PRAGMA`, explicit transaction statements, and metadata
/// table mutations.
pub struct StorageTx<'conn> {
    tx: Transaction<'conn>,
}

impl StorageTx<'_> {
    pub fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StorageError> {
        self.tx
            .execute(sql, params_from_iter(params.iter()))
            .map_err(map_sqlite_error)
    }

    pub fn query_row(&self, sql: &str, params: &[SqlValue]) -> Result<SqlRow, StorageError> {
        let mut stmt = self.tx.prepare(sql).map_err(map_sqlite_error)?;
        let col_count = stmt.column_count();
        let mut rows = stmt
            .query(params_from_iter(params.iter()))
            .map_err(map_sqlite_error)?;
        match rows.next().map_err(map_sqlite_error)? {
            None => Err(StorageError::TransactionFailed(
                "query returned no rows".to_owned(),
            )),
            Some(row) => snapshot_row(row, col_count),
        }
    }
}

fn snapshot_row(row: &rusqlite::Row<'_>, col_count: usize) -> Result<SqlRow, StorageError> {
    let mut values = Vec::with_capacity(col_count);
    for idx in 0..col_count {
        let raw = row.get_ref(idx).map_err(map_sqlite_error)?;
        values.push(SqlValue::from_value_ref(raw)?);
    }
    Ok(SqlRow { values })
}

/// Removes a freshly created (never previously existing) DB file and its sidecars if
/// `OpenMode::CreateNew` fails before completion. Never armed for `OpenMode::OpenExisting`.
struct NewDbCleanupGuard {
    path: PathBuf,
    #[cfg(unix)]
    inode: (u64, u64),
    armed: bool,
}

impl Drop for NewDbCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let remove_main = match fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_file() => {
                #[cfg(unix)]
                {
                    (meta.dev(), meta.ino()) == self.inode
                }
                #[cfg(not(unix))]
                {
                    true
                }
            }
            _ => false,
        };
        if remove_main {
            let _ = fs::remove_file(&self.path);
            for suffix in ["-wal", "-shm", "-journal"] {
                let side = sidecar_path(&self.path, suffix);
                if let Ok(meta) = fs::symlink_metadata(&side) {
                    if meta.file_type().is_file() {
                        let _ = fs::remove_file(&side);
                    }
                }
            }
        }
    }
}

/// Single-owner handle to an encrypted SQLCipher profile database.
///
/// Field drop order is security-critical: `conn` closes strictly **before** `_owner_guard`
/// releases the OS advisory file lock and in-process owner registry slot.
pub struct ProfileStorage {
    conn: Option<Connection>,
    profile_id: ProfileId,
    db_path: PathBuf,
    build_info: StorageBuildInfo,
    _owner_guard: OwnerGuard,
}

impl ProfileStorage {
    /// Opens or creates an encrypted SQLCipher profile database using a trusted resolver.
    pub fn open(
        resolver: &dyn ProfileResolver,
        profile_id: ProfileId,
        mode: OpenMode,
        config: StorageConfig,
    ) -> Result<Self, StorageError> {
        config.validate()?;
        init_zeroizing_allocator()?;

        let resolved = resolver.resolve(&profile_id)?;
        let raw_path = resolved.path;
        let key = resolved.key;

        let file_name = raw_path
            .file_name()
            .filter(|n| !n.is_empty())
            .ok_or(StorageError::ForeignFile("database path lacks a file name"))?
            .to_os_string();
        let parent = raw_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(StorageError::ForeignFile(
                "database path lacks a parent directory",
            ))?;
        let parent_inode = ensure_private_parent_dir(parent, mode == OpenMode::CreateNew)?;

        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| StorageError::Io(format!("canonicalize parent dir: {}", e.kind())))?;
        #[cfg(unix)]
        if let Some(expected_parent_ino) = parent_inode {
            let canon_parent_meta = fs::symlink_metadata(&canon_parent).map_err(|e| {
                StorageError::Io(format!("stat canonical parent dir: {}", e.kind()))
            })?;
            verify_private_unix_dir_meta(&canon_parent_meta)?;
            if (canon_parent_meta.dev(), canon_parent_meta.ino()) != expected_parent_ino {
                return Err(StorageError::ForeignFile(
                    "parent directory identity changed during open",
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = parent_inode;
        let canon_path = canon_parent.join(&file_name);

        let existing_inode = preflight_target_identity(&canon_path, mode)?;
        let mut owner_guard = OwnerGuard::acquire(
            &profile_id,
            canon_path.clone(),
            #[cfg(unix)]
            existing_inode,
        )?;
        #[cfg(not(unix))]
        let _ = existing_inode;

        // Inspect file size, header bytes, and sidecars strictly AFTER holding OwnerGuard so
        // OpenExisting never races with an in-progress CreateNew or NewDbCleanupGuard::drop.
        preflight_target_after_lock(
            &canon_path,
            mode,
            #[cfg(unix)]
            existing_inode,
        )?;

        let mut create_cleanup = match mode {
            OpenMode::CreateNew => {
                // Create file atomically with strict 0600 permissions before handing path to SQLite.
                let created_file = create_new_private_file(&canon_path)?;
                #[cfg(unix)]
                let inode = {
                    let meta = created_file
                        .metadata()
                        .map_err(|e| StorageError::Io(format!("fstat new db: {}", e.kind())))?;
                    (meta.dev(), meta.ino())
                };
                drop(created_file);
                let guard = NewDbCleanupGuard {
                    path: canon_path.clone(),
                    #[cfg(unix)]
                    inode,
                    armed: true,
                };
                #[cfg(unix)]
                owner_guard.register_created_inode(inode)?;
                Some(guard)
            }
            OpenMode::OpenExisting => None,
        };

        // Open strictly without SQLITE_OPEN_CREATE or SQLITE_OPEN_URI to prevent file creation
        // races and URI parameter injection.
        let open_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn =
            Connection::open_with_flags(&canon_path, open_flags).map_err(map_sqlite_error)?;

        #[cfg(unix)]
        if let Some(expected_parent_ino) = parent_inode {
            let re_parent_meta = fs::symlink_metadata(&canon_parent)
                .map_err(|e| StorageError::Io(format!("re-stat parent dir: {}", e.kind())))?;
            verify_private_unix_dir_meta(&re_parent_meta)?;
            if (re_parent_meta.dev(), re_parent_meta.ino()) != expected_parent_ino {
                return Err(StorageError::ForeignFile(
                    "parent directory identity changed during open",
                ));
            }
        }
        #[cfg(unix)]
        let expected_inode = create_cleanup.as_ref().map(|g| g.inode).or(existing_inode);
        #[cfg(unix)]
        if let Some(expected_ino) = expected_inode {
            let after_meta = fs::symlink_metadata(&canon_path)
                .map_err(|e| StorageError::Io(format!("re-stat db file: {}", e.kind())))?;
            verify_private_unix_meta(&after_meta)?;
            if (after_meta.dev(), after_meta.ino()) != expected_ino {
                return Err(StorageError::ForeignFile(
                    "database file identity changed during open",
                ));
            }
        }

        // 1. Verify SQLCipher codec exists before keying or reading DB pages.
        let sqlcipher_version = query_codec_version(&conn)?;

        // 2. Harden connection: forbid ATTACH, load_extension, trusted_schema; enable defensive.
        let attached_limit = harden_connection(&conn)?;
        // Prevent OpenExisting from checkpointing/unlinking a pre-existing -wal if keying or
        // metadata verification fails; restored to 0 only after every check succeeds.
        if mode == OpenMode::OpenExisting {
            set_db_config_bool(
                &conn,
                ffi::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                1,
                "SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE",
            )?;
        }

        // 3. Apply key strictly before any database page access (zero logging).
        apply_sqlite3_key(&conn, &key)?;
        drop(key);

        // 4. Verify crypto provider and confirm cipher_memory_security remains OFF (0).
        let cipher_provider = query_cipher_provider(&conn)?;
        let actual_cipher_memory_security =
            validate_cipher_memory_security(read_pragma_i64(&conn, "cipher_memory_security")?)?;

        // 5. Enforce locking_mode=EXCLUSIVE strictly BEFORE WAL / first DB read or write.
        let actual_locking_mode =
            set_and_verify_text_pragma(&conn, "locking_mode", "EXCLUSIVE", "exclusive")?;
        let actual_temp_store = set_and_verify_i64_pragma(&conn, "temp_store", "MEMORY", 2)?;
        conn.execute_batch(&format!(
            "PRAGMA busy_timeout = {};",
            config.busy_timeout_ms
        ))
        .map_err(map_sqlite_error)?;
        let expected_cache_size = -i64::from(config.cache_size_kib);
        let actual_cache_size = set_and_verify_i64_pragma(
            &conn,
            "cache_size",
            &expected_cache_size.to_string(),
            expected_cache_size,
        )?;
        let actual_foreign_keys = set_and_verify_i64_pragma(&conn, "foreign_keys", "ON", 1)?;
        let actual_synchronous = set_and_verify_i64_pragma(
            &conn,
            "synchronous",
            config.synchronous.as_pragma_str(),
            config.synchronous.expected_numeric(),
        )?;

        // 6. Mode-specific encrypted WAL initialization / verification and metadata check.
        let (actual_journal_mode, actual_wal_autocheckpoint) = match mode {
            OpenMode::CreateNew => {
                let jm = set_and_verify_text_pragma(&conn, "journal_mode", "WAL", "wal")?;
                let actual_wal_ck = set_and_verify_i64_pragma(
                    &conn,
                    "wal_autocheckpoint",
                    &config.wal_autocheckpoint_pages.to_string(),
                    i64::from(config.wal_autocheckpoint_pages),
                )?;
                initialize_metadata(&mut conn, &profile_id, config.schema_version)?;
                // Passive checkpoint flushes encrypted page 1 to the main file while keeping WAL.
                let (busy, log_frames, checkpointed): (i64, i64, i64) = conn
                    .query_row("PRAGMA wal_checkpoint(PASSIVE);", [], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })
                    .map_err(map_sqlite_error)?;
                if busy != 0 || log_frames < 0 || checkpointed < log_frames {
                    return Err(StorageError::ModeVerificationFailed {
                        pragma: "wal_checkpoint(PASSIVE)",
                        expected: "busy=0,log>=0,checkpointed>=log".to_owned(),
                        actual: format!("busy={busy},log={log_frames},checkpointed={checkpointed}"),
                    });
                }
                check_no_shm_sidecar(&canon_path)?;
                (jm, actual_wal_ck)
            }
            OpenMode::OpenExisting => {
                // Verify journal_mode == WAL before any table/schema read so non-WAL DBs fail closed.
                let jm = read_pragma_text(&conn, "journal_mode")?;
                if !jm.eq_ignore_ascii_case("wal") {
                    return Err(StorageError::ModeVerificationFailed {
                        pragma: "journal_mode",
                        expected: "wal".to_owned(),
                        actual: jm,
                    });
                }
                // Authenticated page read under locking_mode=EXCLUSIVE, WAL, and key.
                let _schema_count: i64 = conn
                    .query_row("SELECT count(*) FROM sqlite_schema;", [], |r| r.get(0))
                    .map_err(map_sqlite_error)?;
                let actual_wal_ck = set_and_verify_i64_pragma(
                    &conn,
                    "wal_autocheckpoint",
                    &config.wal_autocheckpoint_pages.to_string(),
                    i64::from(config.wal_autocheckpoint_pages),
                )?;
                verify_existing_metadata(&conn, &profile_id, config.schema_version)?;
                check_no_shm_sidecar(&canon_path)?;
                (jm.to_ascii_lowercase(), actual_wal_ck)
            }
        };

        // 7. Double-check on-disk header is never plaintext SQLite format 3.
        ensure_file_header_not_plaintext(&canon_path)?;

        let actual_page_size = read_pragma_i64(&conn, "page_size")?;
        let actual_trusted_schema = read_pragma_i64(&conn, "trusted_schema")?;
        let sqlite_version = query_sqlite_version();
        let compile_options = query_compile_options(&conn)?;
        if mode == OpenMode::OpenExisting {
            set_db_config_bool(
                &conn,
                ffi::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                0,
                "SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE",
            )?;
        }
        let omit_memlock_in_compile_options = compile_options
            .iter()
            .any(|opt| opt.to_ascii_uppercase().contains("OMIT_MEMLOCK"));

        let build_info = StorageBuildInfo {
            sqlcipher_version,
            sqlite_version,
            cipher_provider,
            compile_options,
            omit_memlock_in_compile_options,
            zeroizing_allocator_installed: is_zeroizing_allocator_installed(),
            actual_locking_mode,
            actual_journal_mode,
            actual_temp_store,
            actual_synchronous,
            actual_cache_size,
            actual_wal_autocheckpoint,
            actual_cipher_memory_security,
            actual_page_size,
            actual_foreign_keys,
            actual_trusted_schema,
            attached_limit,
            schema_version: config.schema_version,
            mlock_measurement_status: MLOCK_STATUS_UNMEASURED,
        };

        if let Some(guard) = create_cleanup.as_mut() {
            guard.armed = false;
        }

        Ok(Self {
            conn: Some(conn),
            profile_id,
            db_path: canon_path,
            build_info,
            _owner_guard: owner_guard,
        })
    }

    /// Executes `f` inside a single-file `IMMEDIATE` transaction, committing on `Ok` and rolling
    /// back on `Err`.
    pub fn with_transaction<T, F>(&mut self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut StorageTx<'_>) -> Result<T, StorageError>,
    {
        let conn = self.conn.as_mut().ok_or(StorageError::Closed)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_error)?;
        let mut handle = StorageTx { tx };
        // SAFETY: `db` stays valid for the lifetime of `handle`, strictly outliving `_auth`.
        let db = unsafe { handle.tx.handle() };
        let res = {
            let _auth = TxAuthorizerGuard::install(db)?;
            f(&mut handle)
        };
        match res {
            Ok(val) => {
                handle.tx.commit().map_err(map_sqlite_error)?;
                Ok(val)
            }
            Err(err) => {
                let _ = handle.tx.rollback();
                Err(err)
            }
        }
    }

    /// Runs `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, and checks the on-disk header.
    pub fn verify_integrity(&self) -> Result<(), StorageError> {
        let conn = self.conn.as_ref().ok_or(StorageError::Closed)?;
        ensure_file_header_not_plaintext(&self.db_path)?;
        check_no_shm_sidecar(&self.db_path)?;

        let mut stmt = conn
            .prepare("PRAGMA integrity_check;")
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        let mut messages = Vec::new();
        while let Some(row) = rows.next().map_err(map_sqlite_error)? {
            let msg: String = row.get(0).map_err(map_sqlite_error)?;
            messages.push(msg);
        }
        if messages.len() != 1 || !messages[0].eq_ignore_ascii_case("ok") {
            let detail = if messages.is_empty() {
                "empty integrity_check result".to_owned()
            } else {
                format!("integrity_check failed ({} finding(s))", messages.len())
            };
            return Err(StorageError::IntegrityCheckFailed { detail });
        }

        let mut fk_stmt = conn
            .prepare("PRAGMA foreign_key_check;")
            .map_err(map_sqlite_error)?;
        let mut fk_rows = fk_stmt.query([]).map_err(map_sqlite_error)?;
        if fk_rows.next().map_err(map_sqlite_error)?.is_some() {
            return Err(StorageError::IntegrityCheckFailed {
                detail: "foreign_key_check returned violations".to_owned(),
            });
        }
        Ok(())
    }

    /// Returns verified SQLCipher/SQLite build metadata and actual PRAGMAs captured at open time.
    pub fn build_info(&self) -> &StorageBuildInfo {
        &self.build_info
    }

    /// Returns the validated [`ProfileId`] bound to this open handle.
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Closes the SQLite connection strictly before releasing the profile ownership guard.
    pub fn close(mut self) -> Result<(), StorageError> {
        let Some(conn) = self.conn.take() else {
            return Err(StorageError::Closed);
        };
        match conn.close() {
            Ok(()) => Ok(()),
            Err((_conn, err)) => Err(map_sqlite_error(err)),
        }
    }
}

/// Pure helper verifying `PRAGMA cipher_version` yielded a non-empty codec string.
pub(crate) fn validate_codec_version(raw: Option<String>) -> Result<String, StorageError> {
    match raw {
        Some(v) if !v.trim().is_empty() => Ok(v.trim().to_owned()),
        _ => Err(StorageError::CodecUnavailable),
    }
}

/// Pure helper verifying `PRAGMA cipher_memory_security` remains `OFF` (`0`).
pub(crate) fn validate_cipher_memory_security(actual: i64) -> Result<i64, StorageError> {
    if actual != 0 {
        return Err(StorageError::CipherMemorySecurityEnabled);
    }
    Ok(actual)
}

fn preflight_target_identity(
    path: &Path,
    mode: OpenMode,
) -> Result<Option<(u64, u64)>, StorageError> {
    match mode {
        OpenMode::CreateNew => match fs::symlink_metadata(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(format!(
                "inspect target db path: {}",
                err.kind()
            ))),
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    Err(StorageError::ForeignFile(
                        "target path already exists as a non-regular file",
                    ))
                } else {
                    Err(StorageError::DatabaseAlreadyExists)
                }
            }
        },
        OpenMode::OpenExisting => {
            let meta = match fs::symlink_metadata(path) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return Err(StorageError::DatabaseNotFound);
                }
                Err(err) => {
                    return Err(StorageError::Io(format!(
                        "inspect existing db path: {}",
                        err.kind()
                    )));
                }
                Ok(m) => m,
            };
            #[cfg(unix)]
            verify_private_unix_meta(&meta)?;
            #[cfg(not(unix))]
            if !meta.file_type().is_file() {
                return Err(StorageError::ForeignFile(
                    "database path must be a regular non-symlink file",
                ));
            }
            #[cfg(unix)]
            {
                Ok(Some((meta.dev(), meta.ino())))
            }
            #[cfg(not(unix))]
            {
                Ok(None)
            }
        }
    }
}

fn preflight_target_after_lock(
    path: &Path,
    mode: OpenMode,
    #[cfg(unix)] expected_inode: Option<(u64, u64)>,
) -> Result<(), StorageError> {
    match mode {
        OpenMode::CreateNew => {
            for suffix in ["-wal", "-shm", "-journal"] {
                let side = sidecar_path(path, suffix);
                match fs::symlink_metadata(&side) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(StorageError::Io(format!(
                            "inspect sidecar path: {}",
                            err.kind()
                        )));
                    }
                    Ok(_) => {
                        return Err(StorageError::ForeignFile(
                            "pre-existing SQLite sidecar file blocks CreateNew",
                        ));
                    }
                }
            }
            Ok(())
        }
        OpenMode::OpenExisting => {
            let meta = match fs::symlink_metadata(path) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return Err(StorageError::DatabaseNotFound);
                }
                Err(err) => {
                    return Err(StorageError::Io(format!(
                        "inspect existing db path: {}",
                        err.kind()
                    )));
                }
                Ok(m) => m,
            };
            #[cfg(unix)]
            {
                verify_private_unix_meta(&meta)?;
                if let Some(expected_ino) = expected_inode {
                    if (meta.dev(), meta.ino()) != expected_ino {
                        return Err(StorageError::ForeignFile(
                            "database file identity changed during open",
                        ));
                    }
                }
            }
            #[cfg(not(unix))]
            if !meta.file_type().is_file() {
                return Err(StorageError::ForeignFile(
                    "database path must be a regular non-symlink file",
                ));
            }
            if meta.len() == 0 {
                return Err(StorageError::ForeignFile("database file is empty"));
            }
            if meta.len() < 16 {
                return Err(StorageError::ForeignFile("database file is truncated"));
            }
            ensure_file_header_not_plaintext(path)?;
            check_no_shm_sidecar(path)?;
            for suffix in ["-wal", "-journal"] {
                let side = sidecar_path(path, suffix);
                match fs::symlink_metadata(&side) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(StorageError::Io(format!(
                            "inspect sidecar path: {}",
                            err.kind()
                        )));
                    }
                    Ok(side_meta) => {
                        #[cfg(unix)]
                        verify_private_unix_meta(&side_meta)?;
                        #[cfg(not(unix))]
                        if !side_meta.file_type().is_file() {
                            return Err(StorageError::ForeignFile(
                                "sidecar path must be a regular non-symlink file",
                            ));
                        }
                        // Refuse rollback journals before SQLite can trigger hot-journal playback.
                        if suffix == "-journal" {
                            return Err(StorageError::ModeVerificationFailed {
                                pragma: "journal_mode",
                                expected: "wal".to_owned(),
                                actual: "journal_sidecar_present".to_owned(),
                            });
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

fn create_new_private_file(path: &Path) -> Result<File, StorageError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            StorageError::DatabaseAlreadyExists
        } else {
            StorageError::Io(format!("create db file: {}", err.kind()))
        }
    })
}

fn ensure_file_header_not_plaintext(path: &Path) -> Result<(), StorageError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| StorageError::Io(format!("read db header: {}", e.kind())))?;
    let mut header = [0u8; 16];
    let mut filled = 0usize;
    while filled < header.len() {
        match file.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(StorageError::Io(format!(
                    "read db header bytes: {}",
                    err.kind()
                )));
            }
        }
    }
    if filled == 0 {
        return Err(StorageError::ForeignFile("database file is empty"));
    }
    if filled < header.len() {
        return Err(StorageError::ForeignFile("database file is truncated"));
    }
    if &header == SQLITE_PLAIN_HEADER {
        return Err(StorageError::PlaintextDatabase);
    }
    Ok(())
}

fn check_no_shm_sidecar(path: &Path) -> Result<(), StorageError> {
    let shm = sidecar_path(path, "-shm");
    match fs::symlink_metadata(&shm) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StorageError::Io(format!(
            "inspect -shm sidecar: {}",
            err.kind()
        ))),
        Ok(_) => Err(StorageError::ForeignFile(
            "unexpected -shm shared-memory WAL index present",
        )),
    }
}

fn query_codec_version(conn: &Connection) -> Result<String, StorageError> {
    let mut stmt = conn
        .prepare("PRAGMA cipher_version;")
        .map_err(|_| StorageError::CodecUnavailable)?;
    let mut rows = stmt.query([]).map_err(|_| StorageError::CodecUnavailable)?;
    let first = match rows.next() {
        Ok(Some(row)) => row.get::<_, String>(0).ok(),
        Ok(None) => None,
        Err(_) => return Err(StorageError::CodecUnavailable),
    };
    validate_codec_version(first)
}

fn query_cipher_provider(conn: &Connection) -> Result<String, StorageError> {
    let mut stmt = conn
        .prepare("PRAGMA cipher_provider;")
        .map_err(|_| StorageError::CodecUnavailable)?;
    let mut rows = stmt.query([]).map_err(|_| StorageError::CodecUnavailable)?;
    let first = match rows.next() {
        Ok(Some(row)) => row.get::<_, String>(0).ok(),
        Ok(None) => None,
        Err(_) => return Err(StorageError::CodecUnavailable),
    };
    validate_codec_version(first)
}

fn harden_connection(conn: &Connection) -> Result<i32, StorageError> {
    // SAFETY: `conn.handle()` is valid for the duration of this call; SQLite API calls run on
    // the single owner handle before returning it.
    unsafe {
        let db = conn.handle();
        let _prev = ffi::sqlite3_limit(db, ffi::SQLITE_LIMIT_ATTACHED, 0);
        let current = ffi::sqlite3_limit(db, ffi::SQLITE_LIMIT_ATTACHED, -1);
        if current != 0 {
            return Err(StorageError::ModeVerificationFailed {
                pragma: "SQLITE_LIMIT_ATTACHED",
                expected: "0".to_owned(),
                actual: current.to_string(),
            });
        }

        for (op, value, label) in [
            (
                ffi::SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
                0 as c_int,
                "SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION",
            ),
            (
                ffi::SQLITE_DBCONFIG_TRUSTED_SCHEMA,
                0 as c_int,
                "SQLITE_DBCONFIG_TRUSTED_SCHEMA",
            ),
            (
                ffi::SQLITE_DBCONFIG_DEFENSIVE,
                1 as c_int,
                "SQLITE_DBCONFIG_DEFENSIVE",
            ),
        ] {
            set_db_config_bool(conn, op, value, label)?;
        }
        Ok(current)
    }
}

fn set_db_config_bool(
    conn: &Connection,
    op: c_int,
    value: c_int,
    label: &'static str,
) -> Result<(), StorageError> {
    let mut out: c_int = -1;
    // SAFETY: `conn.handle()` is valid for the duration of this call.
    let rc =
        unsafe { ffi::sqlite3_db_config(conn.handle(), op, value, std::ptr::addr_of_mut!(out)) };
    if rc != ffi::SQLITE_OK || out != value {
        return Err(StorageError::ModeVerificationFailed {
            pragma: label,
            expected: value.to_string(),
            actual: format!("rc={rc},out={out}"),
        });
    }
    Ok(())
}

fn apply_sqlite3_key(conn: &Connection, key: &StorageKey) -> Result<(), StorageError> {
    let encoded = key.encode_for_sqlite3_key()?;
    let key_len = c_int::try_from(encoded.len()).map_err(|_| StorageError::EmptyKey)?;
    // SAFETY: `conn.handle()` is valid; `encoded` stays alive and immutable across `sqlite3_key`
    // and is zeroized immediately on drop when this function returns.
    let rc = unsafe { ffi::sqlite3_key(conn.handle(), encoded.as_ptr().cast(), key_len) };
    if rc != ffi::SQLITE_OK {
        return Err(StorageError::WrongKeyOrNotEncrypted);
    }
    Ok(())
}

fn read_pragma_text(conn: &Connection, pragma: &'static str) -> Result<String, StorageError> {
    let sql = format!("PRAGMA {pragma};");
    conn.query_row(&sql, [], |row| row.get::<_, String>(0))
        .map_err(map_sqlite_error)
}

fn read_pragma_i64(conn: &Connection, pragma: &'static str) -> Result<i64, StorageError> {
    let sql = format!("PRAGMA {pragma};");
    conn.query_row(&sql, [], |row| match row.get_ref(0)? {
        ValueRef::Integer(n) => Ok(n),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).map_err(|_| {
                rusqlite::Error::InvalidColumnType(
                    0,
                    pragma.to_owned(),
                    rusqlite::types::Type::Text,
                )
            })?;
            if s.eq_ignore_ascii_case("off") || s == "0" {
                Ok(0)
            } else if s.eq_ignore_ascii_case("on") || s == "1" {
                Ok(1)
            } else {
                s.parse::<i64>().map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        0,
                        pragma.to_owned(),
                        rusqlite::types::Type::Integer,
                    )
                })
            }
        }
        other => Err(rusqlite::Error::InvalidColumnType(
            0,
            pragma.to_owned(),
            other.data_type(),
        )),
    })
    .map_err(map_sqlite_error)
}

fn set_and_verify_text_pragma(
    conn: &Connection,
    pragma: &'static str,
    value: &str,
    expected_lower: &'static str,
) -> Result<String, StorageError> {
    let sql = format!("PRAGMA {pragma} = {value};");
    let actual: String = conn
        .query_row(&sql, [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if !actual.eq_ignore_ascii_case(expected_lower) {
        return Err(StorageError::ModeVerificationFailed {
            pragma,
            expected: expected_lower.to_owned(),
            actual,
        });
    }
    Ok(actual.to_ascii_lowercase())
}

fn set_and_verify_i64_pragma(
    conn: &Connection,
    pragma: &'static str,
    value: &str,
    expected: i64,
) -> Result<i64, StorageError> {
    let sql = format!("PRAGMA {pragma} = {value};");
    conn.execute_batch(&sql).map_err(map_sqlite_error)?;
    let actual = read_pragma_i64(conn, pragma)?;
    if actual != expected {
        return Err(StorageError::ModeVerificationFailed {
            pragma,
            expected: expected.to_string(),
            actual: actual.to_string(),
        });
    }
    Ok(actual)
}

fn initialize_metadata(
    conn: &mut Connection,
    profile_id: &ProfileId,
    schema_version: u32,
) -> Result<(), StorageError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_error)?;
    tx.execute_batch(&format!(
        "CREATE TABLE {META_TABLE_NAME} (
            singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
            profile_id TEXT NOT NULL,
            schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
            created_at_ms INTEGER NOT NULL
        ) STRICT;"
    ))
    .map_err(map_sqlite_error)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    tx.execute(
        &format!(
            "INSERT INTO {META_TABLE_NAME} (singleton_id, profile_id, schema_version, created_at_ms)
             VALUES (1, ?1, ?2, ?3);"
        ),
        rusqlite::params![profile_id.as_str(), i64::from(schema_version), now_ms],
    )
    .map_err(map_sqlite_error)?;
    tx.commit().map_err(map_sqlite_error)?;
    Ok(())
}

fn verify_existing_metadata(
    conn: &Connection,
    profile_id: &ProfileId,
    expected_schema_version: u32,
) -> Result<(), StorageError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1;",
            [META_TABLE_NAME],
            |r| r.get(0),
        )
        .map(Some)
        .or_else(|err| match err {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(map_sqlite_error(other)),
        })?;
    if exists.is_none() {
        return Err(StorageError::ForeignFile(
            "encrypted database is missing guanxi storage metadata",
        ));
    }

    let mut stmt = conn
        .prepare(&format!(
            "SELECT profile_id, schema_version FROM {META_TABLE_NAME};"
        ))
        .map_err(map_sqlite_error)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
    let first = rows
        .next()
        .map_err(map_sqlite_error)?
        .ok_or(StorageError::ForeignFile("storage metadata table is empty"))?;
    let stored_profile: String = first.get(0).map_err(map_sqlite_error)?;
    let stored_schema_i64: i64 = first.get(1).map_err(map_sqlite_error)?;
    if rows.next().map_err(map_sqlite_error)?.is_some() {
        return Err(StorageError::ForeignFile(
            "storage metadata table contains multiple rows",
        ));
    }

    if stored_profile != profile_id.as_str() {
        return Err(StorageError::ProfileMismatch);
    }
    let found_version =
        u32::try_from(stored_schema_i64).map_err(|_| StorageError::IncompatibleSchema {
            found: 0,
            expected: expected_schema_version,
        })?;
    if found_version != expected_schema_version {
        return Err(StorageError::IncompatibleSchema {
            found: found_version,
            expected: expected_schema_version,
        });
    }
    Ok(())
}

fn query_sqlite_version() -> String {
    // SAFETY: `sqlite3_libversion()` returns a static NUL-terminated ASCII version string.
    unsafe {
        let ptr = ffi::sqlite3_libversion();
        if ptr.is_null() {
            "unknown".to_owned()
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }
}

fn query_compile_options(conn: &Connection) -> Result<Vec<String>, StorageError> {
    let mut stmt = conn
        .prepare("PRAGMA compile_options;")
        .map_err(map_sqlite_error)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
    let mut opts = Vec::new();
    while let Some(row) = rows.next().map_err(map_sqlite_error)? {
        let opt: String = row.get(0).map_err(map_sqlite_error)?;
        opts.push(opt);
    }
    Ok(opts)
}

struct TxAuthorizerGuard {
    db: *mut ffi::sqlite3,
}

impl TxAuthorizerGuard {
    fn install(db: *mut ffi::sqlite3) -> Result<Self, StorageError> {
        // SAFETY: `db` stays valid until this guard is dropped before commit/rollback.
        let rc =
            unsafe { ffi::sqlite3_set_authorizer(db, Some(tx_authorizer), std::ptr::null_mut()) };
        if rc != ffi::SQLITE_OK {
            return Err(StorageError::ModeVerificationFailed {
                pragma: "sqlite3_set_authorizer",
                expected: "0".to_owned(),
                actual: rc.to_string(),
            });
        }
        Ok(Self { db })
    }
}

impl Drop for TxAuthorizerGuard {
    fn drop(&mut self) {
        // SAFETY: `db` remains alive while `StorageTx` is held inside `with_transaction`.
        unsafe {
            let _ = ffi::sqlite3_set_authorizer(self.db, None, std::ptr::null_mut());
        }
    }
}

unsafe fn cstr_eq_ascii_ci(ptr: *const c_char, expected: &str) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: SQLite passes NUL-terminated C strings for non-null authorizer arguments.
    unsafe { CStr::from_ptr(ptr).to_bytes() }.eq_ignore_ascii_case(expected.as_bytes())
}

extern "C" fn tx_authorizer(
    _user_data: *mut std::ffi::c_void,
    action: c_int,
    arg1: *const c_char,
    arg2: *const c_char,
    db_name: *const c_char,
    _trigger_name: *const c_char,
) -> c_int {
    match action {
        ffi::SQLITE_ATTACH
        | ffi::SQLITE_DETACH
        | ffi::SQLITE_PRAGMA
        | ffi::SQLITE_TRANSACTION
        | ffi::SQLITE_SAVEPOINT
        | ffi::SQLITE_REINDEX
        | ffi::SQLITE_ANALYZE => ffi::SQLITE_DENY,
        ffi::SQLITE_FUNCTION => {
            // SAFETY: `arg2` is either null or a NUL-terminated function name from SQLite.
            if unsafe { cstr_eq_ascii_ci(arg2, "load_extension") } {
                ffi::SQLITE_DENY
            } else {
                ffi::SQLITE_OK
            }
        }
        ffi::SQLITE_INSERT
        | ffi::SQLITE_UPDATE
        | ffi::SQLITE_DELETE
        | ffi::SQLITE_CREATE_TABLE
        | ffi::SQLITE_CREATE_TEMP_TABLE
        | ffi::SQLITE_CREATE_VIEW
        | ffi::SQLITE_CREATE_TEMP_VIEW
        | ffi::SQLITE_DROP_TABLE
        | ffi::SQLITE_DROP_TEMP_TABLE
        | ffi::SQLITE_DROP_VIEW
        | ffi::SQLITE_DROP_TEMP_VIEW
        | ffi::SQLITE_CREATE_VTABLE
        | ffi::SQLITE_DROP_VTABLE => {
            // SAFETY: `arg1` is either null or a NUL-terminated table/view name from SQLite.
            if unsafe { cstr_eq_ascii_ci(arg1, META_TABLE_NAME) } {
                ffi::SQLITE_DENY
            } else {
                ffi::SQLITE_OK
            }
        }
        ffi::SQLITE_ALTER_TABLE => {
            // SAFETY: for SQLITE_ALTER_TABLE, SQLite passes the schema name in `arg1` (leaving
            // `db_name` null in `sqlite3AlterRenameTable`) and the old table name in `arg2`.
            // Check both `arg1` and `db_name` for `"temp"` so renaming a TEMP table onto
            // `_guanxi_storage_meta` cannot shadow `main._guanxi_storage_meta`.
            if unsafe {
                cstr_eq_ascii_ci(arg1, "temp")
                    || cstr_eq_ascii_ci(db_name, "temp")
                    || cstr_eq_ascii_ci(arg2, META_TABLE_NAME)
            } {
                ffi::SQLITE_DENY
            } else {
                ffi::SQLITE_OK
            }
        }
        ffi::SQLITE_CREATE_TRIGGER
        | ffi::SQLITE_CREATE_TEMP_TRIGGER
        | ffi::SQLITE_CREATE_INDEX
        | ffi::SQLITE_CREATE_TEMP_INDEX => {
            // SAFETY: for these actions, `arg2` is the target table name.
            if unsafe { cstr_eq_ascii_ci(arg2, META_TABLE_NAME) } {
                ffi::SQLITE_DENY
            } else {
                ffi::SQLITE_OK
            }
        }
        _ => ffi::SQLITE_OK,
    }
}

fn map_sqlite_error(err: rusqlite::Error) -> StorageError {
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _raw_msg) => {
            let extended = ffi_err.extended_code.get();
            let primary = extended & 0xff;
            match ffi_err.code {
                ErrorCode::NotADatabase => StorageError::WrongKeyOrNotEncrypted,
                ErrorCode::DatabaseCorrupt => StorageError::IntegrityCheckFailed {
                    detail: "sqlite_corrupt".to_owned(),
                },
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => StorageError::Database {
                    code: primary,
                    extended_code: extended,
                    message: "database busy or locked",
                },
                ErrorCode::ConstraintViolation => StorageError::Database {
                    code: primary,
                    extended_code: extended,
                    message: "constraint violation",
                },
                ErrorCode::ReadOnly => StorageError::Database {
                    code: primary,
                    extended_code: extended,
                    message: "database is read-only",
                },
                ErrorCode::DiskFull => StorageError::Database {
                    code: primary,
                    extended_code: extended,
                    message: "disk full",
                },
                ErrorCode::OutOfMemory => StorageError::Database {
                    code: primary,
                    extended_code: extended,
                    message: "out of memory",
                },
                ErrorCode::PermissionDenied | ErrorCode::CannotOpen => StorageError::Database {
                    code: primary,
                    extended_code: extended,
                    message: "cannot open database file",
                },
                _ => StorageError::Database {
                    code: primary,
                    extended_code: extended,
                    message: "sqlite operation failed",
                },
            }
        }
        rusqlite::Error::QueryReturnedNoRows => {
            StorageError::TransactionFailed("query returned no rows".to_owned())
        }
        _ => StorageError::TransactionFailed("sqlite wrapper error".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_version_validation_fails_closed() {
        assert_eq!(
            validate_codec_version(None).unwrap_err(),
            StorageError::CodecUnavailable
        );
        assert_eq!(
            validate_codec_version(Some(String::new())).unwrap_err(),
            StorageError::CodecUnavailable
        );
        assert_eq!(
            validate_codec_version(Some("   ".to_owned())).unwrap_err(),
            StorageError::CodecUnavailable
        );
        assert_eq!(
            validate_codec_version(Some(" 4.21.0 community ".to_owned())).unwrap(),
            "4.21.0 community"
        );
    }

    #[test]
    fn cipher_memory_security_validation_fails_closed() {
        assert_eq!(validate_cipher_memory_security(0).unwrap(), 0);
        assert_eq!(
            validate_cipher_memory_security(1).unwrap_err(),
            StorageError::CipherMemorySecurityEnabled
        );
        assert_eq!(
            validate_cipher_memory_security(-1).unwrap_err(),
            StorageError::CipherMemorySecurityEnabled
        );
    }

    #[test]
    fn tx_authorizer_blocks_load_extension_and_temp_alter_with_controls() {
        let call = |action: c_int, arg1: Option<&str>, arg2: Option<&str>, db: Option<&str>| {
            let a1 = arg1.map(|s| std::ffi::CString::new(s).unwrap());
            let a2 = arg2.map(|s| std::ffi::CString::new(s).unwrap());
            let db_c = db.map(|s| std::ffi::CString::new(s).unwrap());
            tx_authorizer(
                std::ptr::null_mut(),
                action,
                a1.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                a2.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                db_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                std::ptr::null(),
            )
        };

        assert_eq!(
            call(ffi::SQLITE_FUNCTION, None, Some("load_extension"), None),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(ffi::SQLITE_FUNCTION, None, Some("LOAD_EXTENSION"), None),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(ffi::SQLITE_FUNCTION, None, Some("length"), None),
            ffi::SQLITE_OK
        );

        assert_eq!(
            call(
                ffi::SQLITE_ALTER_TABLE,
                Some("temp"),
                Some("tmp_shadow"),
                None
            ),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(
                ffi::SQLITE_ALTER_TABLE,
                Some("TEMP"),
                Some("tmp_shadow"),
                None
            ),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(
                ffi::SQLITE_ALTER_TABLE,
                None,
                Some("tmp_shadow"),
                Some("temp")
            ),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(
                ffi::SQLITE_ALTER_TABLE,
                Some("main"),
                Some(META_TABLE_NAME),
                None
            ),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(
                ffi::SQLITE_ALTER_TABLE,
                Some("main"),
                Some("other_table"),
                None
            ),
            ffi::SQLITE_OK
        );

        assert_eq!(
            call(ffi::SQLITE_REINDEX, None, None, None),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(
                ffi::SQLITE_CREATE_TEMP_TABLE,
                Some(META_TABLE_NAME),
                None,
                Some("temp")
            ),
            ffi::SQLITE_DENY
        );
        assert_eq!(
            call(
                ffi::SQLITE_CREATE_TEMP_TABLE,
                Some("tmp_shadow"),
                None,
                Some("temp")
            ),
            ffi::SQLITE_OK
        );
    }
}
