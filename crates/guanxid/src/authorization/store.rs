//! Immutable versioned policy generations and persistent monotonic revocation state (`#80`, `ADR-0009`).

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cedar_policy::{Entities, PolicySet, Schema};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64, parse_json_unique};
use serde::{Deserialize, Serialize};

use super::bundle::{ContextRecordSchema, ValidatedBundle};
use super::crypto::{constant_time_eq, decode_lower_hex_32, to_lower_hex, CanonicalWriter};

const REVOCATION_DIGEST_DOMAIN: &[u8] = b"guanxi.policy.revocation.v1\0";
const MAX_REVOCATION_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_REVOCATION_ID_LEN: usize = 256;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Immutable compiled policy generation published atomically into [`PolicyStore`].
#[derive(Debug)]
pub struct PolicyGeneration {
    pub generation: u64,
    pub bundle_version: String,
    pub bundle_sequence: u64,
    pub bundle_sha256: String,
    pub issuer: String,
    pub key_id: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub(crate) max_clock_skew_ms: u64,
    pub schema_version: String,
    pub scopes: BTreeSet<String>,
    pub policy_ids: BTreeSet<String>,
    pub global_forbid_policy_ids: BTreeSet<String>,
    pub required_context_fields: BTreeSet<String>,
    pub known_action_ids: BTreeSet<String>,
    pub(crate) schema: Schema,
    pub(crate) policy_set: PolicySet,
    pub(crate) base_entities: Entities,
    pub(crate) base_entities_json: serde_json::Value,
    pub(crate) base_entity_uids: BTreeSet<(String, String)>,
    pub(crate) context_schemas: std::collections::BTreeMap<(String, String), ContextRecordSchema>,
}

impl PolicyGeneration {
    /// Returns `true` iff `now_ms` falls within `[issued_at_ms - max_clock_skew_ms, expires_at_ms)`.
    pub fn is_fresh(&self, now_ms: u64) -> bool {
        now_ms.saturating_add(self.max_clock_skew_ms) >= self.issued_at_ms
            && now_ms < self.expires_at_ms
    }

    /// Clones metadata and compiled Cedar structures into a new generation number.
    fn with_generation(&self, generation: u64) -> Arc<Self> {
        Arc::new(Self {
            generation,
            bundle_version: self.bundle_version.clone(),
            bundle_sequence: self.bundle_sequence,
            bundle_sha256: self.bundle_sha256.clone(),
            issuer: self.issuer.clone(),
            key_id: self.key_id.clone(),
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            max_clock_skew_ms: self.max_clock_skew_ms,
            schema_version: self.schema_version.clone(),
            scopes: self.scopes.clone(),
            policy_ids: self.policy_ids.clone(),
            global_forbid_policy_ids: self.global_forbid_policy_ids.clone(),
            required_context_fields: self.required_context_fields.clone(),
            known_action_ids: self.known_action_ids.clone(),
            schema: self.schema.clone(),
            policy_set: self.policy_set.clone(),
            base_entities: self.base_entities.clone(),
            base_entities_json: self.base_entities_json.clone(),
            base_entity_uids: self.base_entity_uids.clone(),
            context_schemas: self.context_schemas.clone(),
        })
    }
}

/// Target object covered by a monotonic revocation entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationTarget {
    Grant(String),
    Peer(String),
    Action(String),
    Scope(String),
    Bundle(String),
}

/// Persistent, strictly monotonic revocation state that never rolls back when returning to an
/// earlier policy bundle (`ADR-0009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationState {
    pub revocation_epoch: u64,
    pub max_seen_generation: u64,
    pub min_bundle_sequence: u64,
    #[serde(default)]
    pub min_sequence_bundle_sha256: Option<String>,
    pub revoked_grants: BTreeSet<String>,
    pub revoked_peers: BTreeSet<String>,
    pub revoked_actions: BTreeSet<String>,
    pub revoked_scopes: BTreeSet<String>,
    pub revoked_bundles: BTreeSet<String>,
    pub integrity_sha256: String,
}

impl Default for RevocationState {
    fn default() -> Self {
        let mut state = Self {
            revocation_epoch: 0,
            max_seen_generation: 0,
            min_bundle_sequence: 0,
            min_sequence_bundle_sha256: None,
            revoked_grants: BTreeSet::new(),
            revoked_peers: BTreeSet::new(),
            revoked_actions: BTreeSet::new(),
            revoked_scopes: BTreeSet::new(),
            revoked_bundles: BTreeSet::new(),
            integrity_sha256: String::new(),
        };
        state.integrity_sha256 = state.compute_integrity_hex();
        state
    }
}

pub(crate) fn is_id_revoked(set: &BTreeSet<String>, raw: &str) -> bool {
    let trimmed = raw.trim();
    set.contains(trimmed) || (trimmed.len() != raw.len() && set.contains(raw))
}

impl RevocationState {
    fn write_digest_fields(&self, w: &mut CanonicalWriter, validate_fields: bool) -> bool {
        w.write_u64(self.revocation_epoch);
        w.write_u64(self.max_seen_generation);
        w.write_u64(self.min_bundle_sequence);
        match &self.min_sequence_bundle_sha256 {
            Some(digest) => {
                if validate_fields && decode_lower_hex_32(digest).is_none() {
                    return false;
                }
                w.write_bool(true);
                w.write_str(digest);
            }
            None => w.write_bool(false),
        }
        for set in [
            &self.revoked_grants,
            &self.revoked_peers,
            &self.revoked_actions,
            &self.revoked_scopes,
            &self.revoked_bundles,
        ] {
            w.write_u64(set.len() as u64);
            for item in set {
                if validate_fields && !is_clean_identifier(item, MAX_REVOCATION_ID_LEN) {
                    return false;
                }
                w.write_str(item);
            }
        }
        true
    }

    /// Computes canonical SHA-256 over all fields except `integrity_sha256`.
    pub fn compute_integrity_hex(&self) -> String {
        let mut w = CanonicalWriter::new(REVOCATION_DIGEST_DOMAIN);
        let _ = self.write_digest_fields(&mut w, false);
        to_lower_hex(&w.finish_sha256())
    }

    /// Refreshes `integrity_sha256` after an authorized monotonic mutation.
    pub fn reseal(&mut self) {
        self.integrity_sha256 = self.compute_integrity_hex();
    }

    /// Verifies digest integrity and numeric safety of a persisted revocation state.
    pub fn verify_integrity(&self) -> bool {
        if !is_js_safe_u64(self.revocation_epoch)
            || !is_js_safe_u64(self.max_seen_generation)
            || !is_js_safe_u64(self.min_bundle_sequence)
        {
            return false;
        }
        let Some(declared) = decode_lower_hex_32(&self.integrity_sha256) else {
            return false;
        };
        let mut w = CanonicalWriter::new(REVOCATION_DIGEST_DOMAIN);
        if !self.write_digest_fields(&mut w, true) {
            return false;
        }
        let computed = w.finish_sha256();
        constant_time_eq(&declared, &computed)
    }

    /// Returns `true` if the target request metadata is revoked in this state.
    /// Matches trimmed identifiers as well so padded whitespace cannot bypass revocation.
    pub fn is_request_revoked(
        &self,
        bundle_version: &str,
        scope: Option<&str>,
        grant_id: Option<&str>,
        peer_id: Option<&str>,
        action_id: &str,
    ) -> bool {
        is_id_revoked(&self.revoked_bundles, bundle_version)
            || scope.is_some_and(|s| is_id_revoked(&self.revoked_scopes, s))
            || grant_id.is_some_and(|g| is_id_revoked(&self.revoked_grants, g))
            || peer_id.is_some_and(|p| is_id_revoked(&self.revoked_peers, p))
            || is_id_revoked(&self.revoked_actions, action_id)
    }
}

/// Persistence failure returned by [`RevocationPersistence`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistenceError {
    IoFailed,
    Corrupted,
    MissingRequiredState,
    Oversized,
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IoFailed => f.write_str("revocation persistence I/O failed"),
            Self::Corrupted => f.write_str("revocation persistence state is corrupted"),
            Self::MissingRequiredState => {
                f.write_str("required revocation persistence state is missing")
            }
            Self::Oversized => f.write_str("revocation persistence file exceeds limit"),
        }
    }
}

impl std::error::Error for PersistenceError {}

/// Storage abstraction backing monotonic [`RevocationState`] across restarts and crashes.
pub trait RevocationPersistence: Send + Sync {
    /// Loads persisted revocation state (`Ok(None)` only for a fresh uninitialized store when
    /// absence is explicitly allowed).
    fn load(&self) -> Result<Option<RevocationState>, PersistenceError>;
    /// Atomically persists the updated monotonic revocation state before visibility changes.
    fn save(&self, state: &RevocationState) -> Result<(), PersistenceError>;
}

/// In-memory persistence backend for isolated unit tests.
#[derive(Default)]
pub struct InMemoryRevocationPersistence {
    state: Mutex<Option<RevocationState>>,
}

fn is_monotonic_advance(prev: &RevocationState, next: &RevocationState) -> bool {
    let seq_floor_ok = if next.min_bundle_sequence > prev.min_bundle_sequence {
        next.min_sequence_bundle_sha256.is_some()
    } else if next.min_bundle_sequence == prev.min_bundle_sequence {
        prev.min_sequence_bundle_sha256.is_none()
            || prev.min_sequence_bundle_sha256 == next.min_sequence_bundle_sha256
    } else {
        false
    };
    next.revocation_epoch >= prev.revocation_epoch
        && next.max_seen_generation >= prev.max_seen_generation
        && seq_floor_ok
        && prev.revoked_grants.is_subset(&next.revoked_grants)
        && prev.revoked_peers.is_subset(&next.revoked_peers)
        && prev.revoked_actions.is_subset(&next.revoked_actions)
        && prev.revoked_scopes.is_subset(&next.revoked_scopes)
        && prev.revoked_bundles.is_subset(&next.revoked_bundles)
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> Result<fs::File, PersistenceError> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
                PersistenceError::Corrupted
            } else {
                PersistenceError::IoFailed
            }
        })
}

#[cfg(not(unix))]
fn open_regular_nofollow(path: &Path) -> Result<fs::File, PersistenceError> {
    fs::File::open(path).map_err(|_| PersistenceError::IoFailed)
}

impl RevocationPersistence for InMemoryRevocationPersistence {
    fn load(&self) -> Result<Option<RevocationState>, PersistenceError> {
        let guard = self.state.lock().map_err(|_| PersistenceError::IoFailed)?;
        Ok(guard.clone())
    }

    fn save(&self, state: &RevocationState) -> Result<(), PersistenceError> {
        if !state.verify_integrity() {
            return Err(PersistenceError::Corrupted);
        }
        let mut guard = self.state.lock().map_err(|_| PersistenceError::IoFailed)?;
        if let Some(prev) = guard.as_ref() {
            if !is_monotonic_advance(prev, state) {
                return Err(PersistenceError::Corrupted);
            }
        }
        *guard = Some(state.clone());
        Ok(())
    }
}

/// Atomic file-backed persistence backend (`temp -> sync_all -> rename`, `0600` on Unix).
pub struct FileRevocationPersistence {
    path: PathBuf,
    require_existing: bool,
}

impl FileRevocationPersistence {
    /// Opens a file-backed revocation store. When `require_existing` is `true`, a missing file
    /// fails closed with [`PersistenceError::MissingRequiredState`] (preventing silent reset on
    /// restart after deletion).
    pub fn new(path: PathBuf, require_existing: bool) -> Self {
        Self {
            path,
            require_existing,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl RevocationPersistence for FileRevocationPersistence {
    fn load(&self) -> Result<Option<RevocationState>, PersistenceError> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return if self.require_existing {
                    Err(PersistenceError::MissingRequiredState)
                } else {
                    Ok(None)
                };
            }
            Err(_) => return Err(PersistenceError::IoFailed),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PersistenceError::Corrupted);
        }
        if meta.len() > MAX_REVOCATION_FILE_BYTES {
            return Err(PersistenceError::Oversized);
        }
        let file = open_regular_nofollow(&self.path)?;
        let fmeta = file.metadata().map_err(|_| PersistenceError::IoFailed)?;
        if !fmeta.is_file() {
            return Err(PersistenceError::Corrupted);
        }
        if fmeta.len() > MAX_REVOCATION_FILE_BYTES {
            return Err(PersistenceError::Oversized);
        }
        let mut raw = String::new();
        file.take(MAX_REVOCATION_FILE_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|_| PersistenceError::IoFailed)?;
        if raw.len() as u64 > MAX_REVOCATION_FILE_BYTES {
            return Err(PersistenceError::Oversized);
        }
        let value = parse_json_unique(&raw).map_err(|_| PersistenceError::Corrupted)?;
        let state: RevocationState =
            serde_json::from_value(value).map_err(|_| PersistenceError::Corrupted)?;
        if !state.verify_integrity() {
            return Err(PersistenceError::Corrupted);
        }
        Ok(Some(state))
    }

    fn save(&self, state: &RevocationState) -> Result<(), PersistenceError> {
        if !state.verify_integrity() {
            return Err(PersistenceError::Corrupted);
        }
        if let Some(prev) = self.load()? {
            if !is_monotonic_advance(&prev, state) {
                return Err(PersistenceError::Corrupted);
            }
        }
        let encoded = serde_json::to_vec_pretty(state).map_err(|_| PersistenceError::Corrupted)?;
        if encoded.len() as u64 > MAX_REVOCATION_FILE_BYTES {
            return Err(PersistenceError::Oversized);
        }
        let parent = self.path.parent().ok_or(PersistenceError::IoFailed)?;
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| PersistenceError::IoFailed)?;
        }
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(PersistenceError::IoFailed)?;
        let temp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let write_res = (|| -> Result<(), PersistenceError> {
            let mut file = opts
                .open(&temp_path)
                .map_err(|_| PersistenceError::IoFailed)?;
            file.write_all(&encoded)
                .map_err(|_| PersistenceError::IoFailed)?;
            file.sync_all().map_err(|_| PersistenceError::IoFailed)?;
            drop(file);
            fs::rename(&temp_path, &self.path).map_err(|_| PersistenceError::IoFailed)?;
            #[cfg(unix)]
            {
                let sync_dir = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                let dir = fs::File::open(sync_dir).map_err(|_| PersistenceError::IoFailed)?;
                if let Err(err) = dir.sync_all() {
                    if !matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP)) {
                        return Err(PersistenceError::IoFailed);
                    }
                }
            }
            Ok(())
        })();

        if write_res.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_res
    }
}

/// Snapshot returned by [`PolicyStore::active_snapshot`].
#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub generation: Arc<PolicyGeneration>,
    pub revocations: Arc<RevocationState>,
}

/// Error returned when querying [`PolicyStore::active_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    NoActivePolicy,
    PolicyExpired,
    BundleRevoked,
    ScopeRevoked,
    ScopeNotCovered,
    FreshnessUnconfirmed,
    InternalLockError,
}

/// Error returned by [`PolicyStore`] mutations (`publish`, `revoke`, `rollback_to_previous`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    FreshnessUnconfirmed,
    BundleExpired,
    BundleNotYetValid,
    BundleRevoked,
    SequenceRollback,
    NoPreviousGeneration,
    InvalidTarget,
    CounterOverflow,
    Persistence(PersistenceError),
    InternalLockError,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FreshnessUnconfirmed => {
                f.write_str("policy store freshness is unconfirmed; fail-closed")
            }
            Self::BundleExpired => f.write_str("bundle is already expired"),
            Self::BundleNotYetValid => f.write_str("bundle is not yet valid"),
            Self::BundleRevoked => f.write_str("bundle version is revoked"),
            Self::SequenceRollback => f.write_str("bundle sequence violates monotonic floor"),
            Self::NoPreviousGeneration => f.write_str("no retained previous generation"),
            Self::InvalidTarget => f.write_str("invalid revocation target identifier"),
            Self::CounterOverflow => f.write_str("monotonic generation or epoch overflow"),
            Self::Persistence(err) => write!(f, "{err}"),
            Self::InternalLockError => f.write_str("policy store lock poisoned"),
        }
    }
}

impl std::error::Error for StoreError {}

struct PolicyStoreInner {
    active: Option<Arc<PolicyGeneration>>,
    previous: Option<Arc<PolicyGeneration>>,
    revocations: Arc<RevocationState>,
    freshness_confirmed: bool,
}

/// Thread-safe store holding immutable [`PolicyGeneration`] pointers and persistent monotonic
/// [`RevocationState`].
pub struct PolicyStore {
    persistence: Arc<dyn RevocationPersistence>,
    inner: Mutex<PolicyStoreInner>,
}

impl PolicyStore {
    /// Opens a [`PolicyStore`] backed by `persistence`.
    ///
    /// If loading persisted revocation state fails (corruption, I/O error, or missing required
    /// state on restart), the store starts in fail-closed mode (`freshness_confirmed = false`)
    /// so every protected request is blocked until explicitly recovered.
    pub fn open(
        persistence: Arc<dyn RevocationPersistence>,
    ) -> (Self, Result<(), PersistenceError>) {
        match persistence.load() {
            Ok(Some(loaded)) => (
                Self {
                    persistence,
                    inner: Mutex::new(PolicyStoreInner {
                        active: None,
                        previous: None,
                        revocations: Arc::new(loaded),
                        freshness_confirmed: true,
                    }),
                },
                Ok(()),
            ),
            Ok(None) => (
                Self {
                    persistence,
                    inner: Mutex::new(PolicyStoreInner {
                        active: None,
                        previous: None,
                        revocations: Arc::new(RevocationState::default()),
                        freshness_confirmed: true,
                    }),
                },
                Ok(()),
            ),
            Err(err) => (
                Self {
                    persistence,
                    inner: Mutex::new(PolicyStoreInner {
                        active: None,
                        previous: None,
                        revocations: Arc::new(RevocationState::default()),
                        freshness_confirmed: false,
                    }),
                },
                Err(err),
            ),
        }
    }

    /// Creates a fresh in-memory [`PolicyStore`] with no active policy yet.
    pub fn new_in_memory() -> Self {
        let (store, _) = Self::open(Arc::new(InMemoryRevocationPersistence::default()));
        store
    }

    /// Marks freshness as unconfirmed, blocking all protected actions until recovered.
    pub fn mark_freshness_unconfirmed(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.freshness_confirmed = false;
        }
    }

    /// Atomically publishes a [`ValidatedBundle`] as the next monotonic generation and raises
    /// `min_bundle_sequence` to prevent downgrade replay of older bundles.
    ///
    /// If persistence fails, or if the bundle is expired, revoked, or below the sequence floor,
    /// the previously active generation (if still fresh and unrevoked) remains untouched.
    pub fn publish(
        &self,
        bundle: ValidatedBundle,
        now_ms: u64,
    ) -> Result<Arc<PolicyGeneration>, StoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StoreError::InternalLockError)?;
        self.commit_generation(&mut guard, &bundle.generation_template, now_ms, true)
    }

    /// Re-activates the retained previous policy generation under a **new monotonic generation
    /// number**, strictly preserving all revocations, `revocation_epoch`, and `min_bundle_sequence`
    /// (`ADR-0009`).
    pub fn rollback_to_previous(&self, now_ms: u64) -> Result<Arc<PolicyGeneration>, StoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StoreError::InternalLockError)?;
        if !guard.freshness_confirmed {
            return Err(StoreError::FreshnessUnconfirmed);
        }
        let prev = guard
            .previous
            .clone()
            .ok_or(StoreError::NoPreviousGeneration)?;
        self.commit_generation(&mut guard, &prev, now_ms, false)
    }

    fn commit_generation(
        &self,
        guard: &mut PolicyStoreInner,
        tpl: &PolicyGeneration,
        now_ms: u64,
        check_sequence: bool,
    ) -> Result<Arc<PolicyGeneration>, StoreError> {
        if !guard.freshness_confirmed {
            return Err(StoreError::FreshnessUnconfirmed);
        }
        if now_ms.saturating_add(tpl.max_clock_skew_ms) < tpl.issued_at_ms {
            return Err(StoreError::BundleNotYetValid);
        }
        if now_ms >= tpl.expires_at_ms {
            return Err(StoreError::BundleExpired);
        }
        if guard
            .revocations
            .revoked_bundles
            .contains(&tpl.bundle_version)
        {
            return Err(StoreError::BundleRevoked);
        }
        if check_sequence {
            if tpl.bundle_sequence < guard.revocations.min_bundle_sequence {
                return Err(StoreError::SequenceRollback);
            }
            if tpl.bundle_sequence == guard.revocations.min_bundle_sequence
                && guard.revocations.min_sequence_bundle_sha256.as_deref()
                    != Some(tpl.bundle_sha256.as_str())
            {
                return Err(StoreError::SequenceRollback);
            }
        }

        let next_gen_num = guard
            .revocations
            .max_seen_generation
            .checked_add(1)
            .ok_or(StoreError::CounterOverflow)?;
        if !is_js_safe_u64(next_gen_num) {
            return Err(StoreError::CounterOverflow);
        }

        // Persist the new generation and sequence floor BEFORE publishing in memory (aborted
        // write leaves active untouched).
        let mut next_rev = (*guard.revocations).clone();
        next_rev.max_seen_generation = next_gen_num;
        if check_sequence && tpl.bundle_sequence > next_rev.min_bundle_sequence {
            next_rev.min_bundle_sequence = tpl.bundle_sequence;
            next_rev.min_sequence_bundle_sha256 = Some(tpl.bundle_sha256.clone());
        }
        next_rev.reseal();
        self.persistence
            .save(&next_rev)
            .map_err(StoreError::Persistence)?;

        let next_gen = tpl.with_generation(next_gen_num);
        guard.revocations = Arc::new(next_rev);
        if let Some(prev) = guard.active.replace(Arc::clone(&next_gen)) {
            let same_bundle = prev.bundle_sequence == next_gen.bundle_sequence
                && prev.bundle_sha256 == next_gen.bundle_sha256;
            if !same_bundle {
                guard.previous = Some(prev);
            }
        }
        Ok(next_gen)
    }

    /// Persists a monotonic revocation entry and bumps `revocation_epoch`.
    ///
    /// If persistence fails, returns an error and marks freshness unconfirmed so callers cannot
    /// assume an unpersisted state is safe.
    pub fn revoke(&self, target: RevocationTarget) -> Result<u64, StoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StoreError::InternalLockError)?;
        let raw_id = match &target {
            RevocationTarget::Grant(id)
            | RevocationTarget::Peer(id)
            | RevocationTarget::Action(id)
            | RevocationTarget::Scope(id)
            | RevocationTarget::Bundle(id) => id,
        };
        if !is_clean_identifier(raw_id, MAX_REVOCATION_ID_LEN) {
            return Err(StoreError::InvalidTarget);
        }
        let next_epoch = guard
            .revocations
            .revocation_epoch
            .checked_add(1)
            .ok_or(StoreError::CounterOverflow)?;
        if !is_js_safe_u64(next_epoch) {
            return Err(StoreError::CounterOverflow);
        }

        let mut next_rev = (*guard.revocations).clone();
        next_rev.revocation_epoch = next_epoch;
        match target {
            RevocationTarget::Grant(id) => {
                next_rev.revoked_grants.insert(id);
            }
            RevocationTarget::Peer(id) => {
                next_rev.revoked_peers.insert(id);
            }
            RevocationTarget::Action(id) => {
                next_rev.revoked_actions.insert(id);
            }
            RevocationTarget::Scope(id) => {
                next_rev.revoked_scopes.insert(id);
            }
            RevocationTarget::Bundle(id) => {
                next_rev.revoked_bundles.insert(id);
            }
        }
        next_rev.reseal();

        if let Err(err) = self.persistence.save(&next_rev) {
            // In-memory revocation still advances immediately (fail-closed) while marking
            // persistence freshness unconfirmed until recovery.
            guard.revocations = Arc::new(next_rev);
            guard.freshness_confirmed = false;
            return Err(StoreError::Persistence(err));
        }

        guard.revocations = Arc::new(next_rev);
        Ok(next_epoch)
    }

    /// Returns the active [`PolicySnapshot`] if freshness is confirmed, a generation is loaded,
    /// it has not expired, and its bundle has not been revoked.
    pub fn active_snapshot(&self, now_ms: u64) -> Result<PolicySnapshot, SnapshotError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| SnapshotError::InternalLockError)?;
        if !guard.freshness_confirmed {
            return Err(SnapshotError::FreshnessUnconfirmed);
        }
        let Some(gen) = guard.active.as_ref() else {
            return Err(SnapshotError::NoActivePolicy);
        };
        if !gen.is_fresh(now_ms) {
            return Err(SnapshotError::PolicyExpired);
        }
        if guard
            .revocations
            .revoked_bundles
            .contains(&gen.bundle_version)
        {
            return Err(SnapshotError::BundleRevoked);
        }
        Ok(PolicySnapshot {
            generation: Arc::clone(gen),
            revocations: Arc::clone(&guard.revocations),
        })
    }

    /// Returns the active snapshot verified for a specific `scope`.
    pub fn active_snapshot_for_scope(
        &self,
        scope: &str,
        now_ms: u64,
    ) -> Result<PolicySnapshot, SnapshotError> {
        let snap = self.active_snapshot(now_ms)?;
        if is_id_revoked(&snap.revocations.revoked_scopes, scope) {
            return Err(SnapshotError::ScopeRevoked);
        }
        if !snap.generation.scopes.contains(scope) {
            return Err(SnapshotError::ScopeNotCovered);
        }
        Ok(snap)
    }

    /// Runs a pure in-memory check under the store lock so active generation, freshness, and
    /// revocation state are verified atomically against concurrent `publish`/`revoke` calls.
    ///
    /// Callers MUST NOT perform I/O, block on other locks, or re-enter `PolicyStore` inside `f`.
    pub(crate) fn with_active_snapshot_locked<R>(
        &self,
        scope: &str,
        now_ms: u64,
        f: impl FnOnce(&PolicySnapshot) -> R,
    ) -> Result<R, SnapshotError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| SnapshotError::InternalLockError)?;
        if !guard.freshness_confirmed {
            return Err(SnapshotError::FreshnessUnconfirmed);
        }
        let Some(gen) = guard.active.as_ref() else {
            return Err(SnapshotError::NoActivePolicy);
        };
        if !gen.is_fresh(now_ms) {
            return Err(SnapshotError::PolicyExpired);
        }
        if guard
            .revocations
            .revoked_bundles
            .contains(&gen.bundle_version)
        {
            return Err(SnapshotError::BundleRevoked);
        }
        if is_id_revoked(&guard.revocations.revoked_scopes, scope) {
            return Err(SnapshotError::ScopeRevoked);
        }
        if !gen.scopes.contains(scope) {
            return Err(SnapshotError::ScopeNotCovered);
        }
        let snap = PolicySnapshot {
            generation: Arc::clone(gen),
            revocations: Arc::clone(&guard.revocations),
        };
        Ok(f(&snap))
    }

    /// Returns a copy of the current [`RevocationState`].
    pub fn revocation_state(&self) -> Result<RevocationState, StoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| StoreError::InternalLockError)?;
        Ok((*guard.revocations).clone())
    }

    /// Returns whether freshness is currently confirmed.
    pub fn is_freshness_confirmed(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.freshness_confirmed)
            .unwrap_or(false)
    }
}
