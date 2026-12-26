//! Controlled local file receiver for `bootstrap v3` (`#109`).
//!
//! Uses one locked read/validate/append path on a single safely opened descriptor
//! (`O_NOFOLLOW | O_NONBLOCK`, `O_APPEND` for writes, exclusive non-blocking `flock`, and
//! `fstat`/`lstat` inode match), validates existing limits and uniqueness **before** appending,
//! never modifies a corrupt/ambiguous/busy/oversized log, and propagates both file and parent
//! directory `fsync` errors. This controlled local journal is **not** a deduplication guarantee
//! for arbitrary remote systems.
//!
//! When reading `<profile_dir>/receiver.jsonl`, strictly recognizes legacy 16-field `e23d462`
//! records (`deny_unknown_fields`, unique JSON keys, full validation, byte/record limits, and
//! `operation_key`/`confirmation_id` uniqueness) so new commands with distinct keys can still
//! obtain verified ACKs. Legacy records are **never** promoted to [`VerifiedReceiverReceipt`] and
//! cannot authorize automatic settlement or reserve release; matching legacy keys require manual
//! reconciliation.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use guanxi_contract::{is_clean_identifier, is_js_safe_u64, parse_json_unique};
use serde::{Deserialize, Serialize};

use super::super::protected_dispatch::{ReceiverDelivery, ResponseLost};
use super::{
    synthetic_body_sha256, PROTECTED_INTENT, PROTECTED_METHOD, PROTECTED_ORIGIN, PROTECTED_PATH,
};
use crate::authorization::to_lower_hex;
use crate::storage::budgets::BudgetUsage;
use crate::storage::dispatch::AttemptView;
use crate::storage::finalgate::FinalAdmissionRequest;
use crate::storage::trust::TRUST_METHOD_USE;

pub(super) const RECEIVER_FILE_NAME: &str = "receiver.jsonl";
const MAX_RECEIVER_LOG_BYTES: u64 = 256 * 1024;
const MAX_RECEIVER_RECORDS: usize = 1024;
const CONFIRMATION_ID_PREFIX: &str = "local-rx-";

pub(in crate::local_profile) struct LocalFileReceiver {
    path: PathBuf,
    dir: PathBuf,
    exit_after_write: bool,
    lose_ack_after_write: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiverRecord {
    owner_id: String,
    profile_id: String,
    rpc_method: String,
    operation_key: String,
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    reservation_id: String,
    recipient: String,
    action_sha256: String,
    effect_key: String,
    billing_key: String,
    origin: String,
    method: String,
    path: String,
    intent: String,
    body_sha256: String,
    grant_id: String,
    grant_version: u64,
    binding_id: String,
    binding_version: u64,
    usd_micros: u64,
    tokens: u64,
    wall_time_ms: u64,
    steps: u32,
    policy_generation: u64,
    revocation_epoch: u64,
    confirmation_id: String,
}

/// Exact 16-field receiver log record format written by `e23d462`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyReceiverRecordV1 {
    operation_key: String,
    origin: String,
    method: String,
    path: String,
    intent: String,
    body_sha256: String,
    grant_id: String,
    grant_version: u64,
    binding_id: String,
    binding_version: u64,
    usd_micros: u64,
    tokens: u64,
    steps: u32,
    policy_generation: u64,
    revocation_epoch: u64,
    confirmation_id: String,
}

pub(super) struct ReceiverAckClaim<'a> {
    pub(super) owner_id: &'a str,
    pub(super) profile_id: &'a str,
    pub(super) operation_key: &'a str,
    pub(super) confirmation_id: &'a str,
    pub(super) actual_usd_micros: u64,
    pub(super) actual_tokens: u64,
    pub(super) actual_steps: u64,
}

/// Verified receipt loaded from the controlled local receiver log outside any SQLCipher
/// transaction. Private fields prevent constructing a receipt directly from RPC client input
/// or from a legacy `e23d462` record.
pub(in crate::local_profile) struct VerifiedReceiverReceipt {
    owner_id: String,
    profile_id: String,
    rpc_method: String,
    operation_key: String,
    event_id: String,
    attempt_id: String,
    attempt_no: u64,
    executor_id: String,
    fencing_epoch: u64,
    reservation_id: String,
    recipient: String,
    action_sha256: [u8; 32],
    effect_key: String,
    billing_key: String,
    grant_id: String,
    grant_version: u64,
    binding_id: String,
    binding_version: u64,
    policy_generation: u64,
    confirmation_id: String,
    actual: BudgetUsage,
}

impl VerifiedReceiverReceipt {
    pub(in crate::local_profile) fn retained_bytes(&self) -> Option<usize> {
        [
            &self.owner_id,
            &self.profile_id,
            &self.rpc_method,
            &self.operation_key,
            &self.event_id,
            &self.attempt_id,
            &self.executor_id,
            &self.reservation_id,
            &self.recipient,
            &self.effect_key,
            &self.billing_key,
            &self.grant_id,
            &self.binding_id,
            &self.confirmation_id,
        ]
        .into_iter()
        .try_fold(std::mem::size_of::<Self>(), |n, s| {
            n.checked_add(s.capacity())
        })
    }

    pub(in crate::local_profile) fn owner_id(&self) -> &str {
        &self.owner_id
    }

    pub(in crate::local_profile) fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub(in crate::local_profile) fn rpc_method(&self) -> &str {
        &self.rpc_method
    }

    pub(in crate::local_profile) fn operation_key(&self) -> &str {
        &self.operation_key
    }

    pub(in crate::local_profile) fn event_id(&self) -> &str {
        &self.event_id
    }

    pub(in crate::local_profile) fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    pub(in crate::local_profile) fn attempt_no(&self) -> u64 {
        self.attempt_no
    }

    pub(in crate::local_profile) fn executor_id(&self) -> &str {
        &self.executor_id
    }

    pub(in crate::local_profile) fn fencing_epoch(&self) -> u64 {
        self.fencing_epoch
    }

    pub(in crate::local_profile) fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    pub(in crate::local_profile) fn recipient(&self) -> &str {
        &self.recipient
    }

    pub(in crate::local_profile) fn action_sha256(&self) -> [u8; 32] {
        self.action_sha256
    }

    pub(in crate::local_profile) fn effect_key(&self) -> &str {
        &self.effect_key
    }

    pub(in crate::local_profile) fn billing_key(&self) -> &str {
        &self.billing_key
    }

    pub(in crate::local_profile) fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub(in crate::local_profile) fn grant_version(&self) -> u64 {
        self.grant_version
    }

    pub(in crate::local_profile) fn binding_id(&self) -> &str {
        &self.binding_id
    }

    pub(in crate::local_profile) fn binding_version(&self) -> u64 {
        self.binding_version
    }

    pub(in crate::local_profile) fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    pub(in crate::local_profile) fn confirmation_id(&self) -> &str {
        &self.confirmation_id
    }

    pub(in crate::local_profile) fn actual(&self) -> BudgetUsage {
        self.actual
    }
}

fn expected_confirmation_id(action_hex: &str) -> String {
    format!("{CONFIRMATION_ID_PREFIX}{}", &action_hex[..16])
}

fn from_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(super) fn parse_lower_sha256_hex(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = from_lower_hex_nibble(bytes[idx * 2])?;
        let lo = from_lower_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn is_valid_legacy_confirmation_id(value: &str) -> bool {
    let Some(hex) = value.strip_prefix(CONFIRMATION_ID_PREFIX) else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|b| from_lower_hex_nibble(b).is_some())
}

struct LockedReceiverFile {
    file: File,
    len: u64,
}

fn check_receiver_file_metadata(file: &File, path: &Path) -> Result<u64, &'static str> {
    let meta = file.metadata().map_err(|_| "receiver_log_invalid")?;
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file()
        || meta.nlink() != 1
        || meta.uid() != euid
        || (meta.mode() & 0o077) != 0
    {
        return Err("receiver_log_invalid");
    }
    let path_meta = std::fs::symlink_metadata(path).map_err(|_| "receiver_log_invalid")?;
    if path_meta.dev() != meta.dev() || path_meta.ino() != meta.ino() {
        return Err("receiver_log_invalid");
    }
    Ok(meta.len())
}

fn open_locked_receiver_file(
    path: &Path,
    create_for_write: bool,
) -> Result<LockedReceiverFile, &'static str> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    if create_for_write {
        opts.append(true).create(true).mode(0o600);
    }
    let file = match opts
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if !create_for_write && err.kind() == ErrorKind::NotFound => {
            return Err("receiver_receipt_missing");
        }
        Err(_) => return Err("receiver_log_invalid"),
    };
    // Keep this descriptor open throughout validation, append, sync, and verification.
    // The exclusive lock is released on close, including every early return.
    file.try_lock().map_err(|err| match err {
        std::fs::TryLockError::WouldBlock => "receiver_log_busy",
        std::fs::TryLockError::Error(_) => "receiver_log_invalid",
    })?;
    let len = check_receiver_file_metadata(&file, path)?;
    Ok(LockedReceiverFile { file, len })
}

fn sync_receiver_dir(dir: &Path) -> std::io::Result<()> {
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir)?;
    dir_file.sync_all()
}

#[derive(Default)]
struct ReceiverLogIndex {
    op_keys: BTreeSet<String>,
    conf_ids: BTreeSet<String>,
    event_ids: BTreeSet<String>,
    attempt_ids: BTreeSet<String>,
    reservation_ids: BTreeSet<String>,
    effect_keys: BTreeSet<String>,
    billing_keys: BTreeSet<String>,
    line_count: usize,
}

impl ReceiverLogIndex {
    fn insert_current(&mut self, record: &ReceiverRecord) -> Result<(), &'static str> {
        if !self.op_keys.insert(record.operation_key.clone())
            || !self.conf_ids.insert(record.confirmation_id.clone())
            || !self.event_ids.insert(record.event_id.clone())
            || !self.attempt_ids.insert(record.attempt_id.clone())
            || !self.reservation_ids.insert(record.reservation_id.clone())
            || !self.effect_keys.insert(record.effect_key.clone())
            || !self.billing_keys.insert(record.billing_key.clone())
        {
            return Err("receiver_log_ambiguous");
        }
        Ok(())
    }

    fn insert_legacy(&mut self, legacy: &LegacyReceiverRecordV1) -> Result<(), &'static str> {
        if !self.op_keys.insert(legacy.operation_key.clone())
            || !self.conf_ids.insert(legacy.confirmation_id.clone())
        {
            return Err("receiver_log_ambiguous");
        }
        Ok(())
    }

    fn check_append_limits(&self, current_bytes: u64, line_len: usize) -> Result<(), &'static str> {
        if self.line_count >= MAX_RECEIVER_RECORDS {
            return Err("receiver_log_too_large");
        }
        let line_bytes = u64::try_from(line_len).map_err(|_| "receiver_log_too_large")?;
        let next_bytes = current_bytes
            .checked_add(line_bytes)
            .ok_or("receiver_log_too_large")?;
        if next_bytes > MAX_RECEIVER_LOG_BYTES {
            return Err("receiver_log_too_large");
        }
        Ok(())
    }
}

pub(in crate::local_profile) struct CurrentReceiverSnapshot {
    pub(super) evidence: ReceiptEvidence,
    matches_fixture: bool,
    pub(super) owner_id: String,
    pub(super) profile_id: String,
    pub(super) rpc_method: String,
    pub(super) event_id: String,
    pub(super) attempt_id: String,
    pub(super) attempt_no: u64,
    pub(super) executor_id: String,
    pub(super) fencing_epoch: u64,
    pub(super) reservation_id: String,
    pub(super) action_sha256: [u8; 32],
    pub(super) effect_key: String,
    pub(super) billing_key: String,
    pub(super) wall_time_ms: u64,
}

impl CurrentReceiverSnapshot {
    pub(in crate::local_profile) fn retained_bytes(&self) -> Option<usize> {
        [
            &self.owner_id,
            &self.profile_id,
            &self.rpc_method,
            &self.evidence.operation_key,
            &self.event_id,
            &self.attempt_id,
            &self.executor_id,
            &self.reservation_id,
            &self.evidence.recipient,
            &self.effect_key,
            &self.billing_key,
            &self.evidence.grant_id,
            &self.evidence.binding_id,
            &self.evidence.confirmation_id,
        ]
        .into_iter()
        .try_fold(std::mem::size_of::<Self>(), |n, s| {
            n.checked_add(s.capacity())
        })
    }
}

/// Shared facts used to check coverage. Never sufficient to authorize a settlement.
pub(super) struct ReceiptEvidence {
    pub(super) operation_key: String,
    pub(super) recipient: String,
    pub(super) grant_id: String,
    pub(super) grant_version: u64,
    pub(super) binding_id: String,
    pub(super) binding_version: u64,
    pub(super) policy_generation: u64,
    pub(super) usd_micros: u64,
    pub(super) tokens: u64,
    pub(super) steps: u64,
    pub(super) confirmation_id: String,
}

pub(super) enum ReceiverSnapshotEntry {
    Current(Box<CurrentReceiverSnapshot>),
    Legacy(ReceiptEvidence),
}

pub(super) enum ReceiverSnapshot {
    Absent,
    Loaded(Vec<ReceiverSnapshotEntry>),
}

struct ScannedReceiverLog {
    index: ReceiverLogIndex,
    matched: Option<(ReceiverRecord, [u8; 32])>,
    legacy_matched: bool,
    entries: Vec<ReceiverSnapshotEntry>,
}

fn scan_locked_receiver_log(
    locked: &mut LockedReceiverFile,
    target_op_key: Option<&str>,
) -> Result<ScannedReceiverLog, &'static str> {
    scan_locked_receiver_log_inner(locked, target_op_key, false)
}

fn scan_locked_receiver_log_inner(
    locked: &mut LockedReceiverFile,
    target_op_key: Option<&str>,
    collect_entries: bool,
) -> Result<ScannedReceiverLog, &'static str> {
    if locked.len > MAX_RECEIVER_LOG_BYTES {
        return Err("receiver_log_too_large");
    }
    if locked.len == 0 {
        return Ok(ScannedReceiverLog {
            index: ReceiverLogIndex::default(),
            matched: None,
            legacy_matched: false,
            entries: Vec::new(),
        });
    }
    locked
        .file
        .seek(SeekFrom::Start(0))
        .map_err(|_| "receiver_log_invalid")?;
    let mut buf = Vec::with_capacity(usize::try_from(locked.len).unwrap_or(0));
    (&mut locked.file)
        .take(MAX_RECEIVER_LOG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| "receiver_log_invalid")?;
    let actual_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if actual_len > MAX_RECEIVER_LOG_BYTES {
        return Err("receiver_log_too_large");
    }
    if actual_len != locked.len || !buf.ends_with(b"\n") || buf.contains(&0) {
        return Err("receiver_log_corrupt");
    }
    let text = std::str::from_utf8(&buf).map_err(|_| "receiver_log_corrupt")?;
    let body = text.strip_suffix('\n').ok_or("receiver_log_corrupt")?;
    let mut index = ReceiverLogIndex::default();
    let mut matched = None;
    let mut legacy_matched = false;
    let mut entries = Vec::new();
    for line in body.split('\n') {
        index.line_count += 1;
        if index.line_count > MAX_RECEIVER_RECORDS {
            return Err("receiver_log_too_large");
        }
        if line.is_empty() || line.contains('\r') {
            return Err("receiver_log_corrupt");
        }
        let value = parse_json_unique(line).map_err(|_| "receiver_log_corrupt")?;
        let Some(obj) = value.as_object() else {
            return Err("receiver_log_corrupt");
        };
        if obj.contains_key("attempt_id") {
            let record: ReceiverRecord =
                serde_json::from_value(value).map_err(|_| "receiver_log_corrupt")?;
            let action_sha256 = record.validate()?;
            index.insert_current(&record)?;
            let is_match = target_op_key == Some(record.operation_key.as_str());
            if collect_entries {
                entries.push(ReceiverSnapshotEntry::Current(Box::new(
                    CurrentReceiverSnapshot {
                        matches_fixture: record.matches_fixture(),
                        evidence: ReceiptEvidence {
                            operation_key: record.operation_key.clone(),
                            recipient: record.recipient.clone(),
                            grant_id: record.grant_id.clone(),
                            grant_version: record.grant_version,
                            binding_id: record.binding_id.clone(),
                            binding_version: record.binding_version,
                            policy_generation: record.policy_generation,
                            usd_micros: record.usd_micros,
                            tokens: record.tokens,
                            steps: u64::from(record.steps),
                            confirmation_id: record.confirmation_id.clone(),
                        },
                        owner_id: record.owner_id.clone(),
                        profile_id: record.profile_id.clone(),
                        rpc_method: record.rpc_method.clone(),
                        event_id: record.event_id.clone(),
                        attempt_id: record.attempt_id.clone(),
                        attempt_no: record.attempt_no,
                        executor_id: record.executor_id.clone(),
                        fencing_epoch: record.fencing_epoch,
                        reservation_id: record.reservation_id.clone(),
                        action_sha256,
                        effect_key: record.effect_key.clone(),
                        billing_key: record.billing_key.clone(),
                        wall_time_ms: record.wall_time_ms,
                    },
                )));
            }
            if is_match {
                matched = Some((record, action_sha256));
            }
        } else {
            let legacy: LegacyReceiverRecordV1 =
                serde_json::from_value(value).map_err(|_| "receiver_log_corrupt")?;
            legacy.validate()?;
            index.insert_legacy(&legacy)?;
            if target_op_key == Some(legacy.operation_key.as_str()) {
                legacy_matched = true;
            }
            if collect_entries {
                entries.push(ReceiverSnapshotEntry::Legacy(ReceiptEvidence {
                    operation_key: legacy.operation_key,
                    recipient: format!("{}{}", legacy.origin, legacy.path),
                    grant_id: legacy.grant_id,
                    grant_version: legacy.grant_version,
                    binding_id: legacy.binding_id,
                    binding_version: legacy.binding_version,
                    policy_generation: legacy.policy_generation,
                    usd_micros: legacy.usd_micros,
                    tokens: legacy.tokens,
                    steps: u64::from(legacy.steps),
                    confirmation_id: legacy.confirmation_id,
                }));
            }
        }
    }
    Ok(ScannedReceiverLog {
        index,
        matched,
        legacy_matched,
        entries,
    })
}

fn append_receiver_record(
    path: &Path,
    dir: &Path,
    record: &ReceiverRecord,
    line: &[u8],
) -> Result<LockedReceiverFile, &'static str> {
    if !line.ends_with(b"\n") || line.contains(&0) {
        return Err("receiver_log_corrupt");
    }
    let _ = record.validate()?;
    let mut locked = open_locked_receiver_file(path, true)?;
    let mut scanned = scan_locked_receiver_log(&mut locked, None)?;
    scanned.index.check_append_limits(locked.len, line.len())?;
    scanned.index.insert_current(record)?;
    if locked.file.write_all(line).is_err() || locked.file.sync_all().is_err() {
        return Err("receiver_log_io");
    }
    if sync_receiver_dir(dir).is_err() {
        return Err("receiver_log_io");
    }
    locked.len = locked
        .len
        .checked_add(u64::try_from(line.len()).unwrap_or(u64::MAX))
        .ok_or("receiver_log_too_large")?;
    Ok(locked)
}

fn verify_scanned_receipt(
    scanned: ScannedReceiverLog,
    claim: &ReceiverAckClaim<'_>,
) -> Result<VerifiedReceiverReceipt, &'static str> {
    let Some((record, action_sha256)) = scanned.matched else {
        return Err(if scanned.legacy_matched {
            "receiver_receipt_legacy_manual_reconcile"
        } else {
            "receiver_receipt_missing"
        });
    };
    if !record.matches_fixture()
        || record.owner_id != claim.owner_id
        || record.profile_id != claim.profile_id
        || record.confirmation_id != claim.confirmation_id
        || record.usd_micros != claim.actual_usd_micros
        || record.tokens != claim.actual_tokens
        || u64::from(record.steps) != claim.actual_steps
    {
        return Err("receiver_receipt_mismatch");
    }
    Ok(VerifiedReceiverReceipt {
        owner_id: record.owner_id,
        profile_id: record.profile_id,
        rpc_method: record.rpc_method,
        operation_key: record.operation_key,
        event_id: record.event_id,
        attempt_id: record.attempt_id,
        attempt_no: record.attempt_no,
        executor_id: record.executor_id,
        fencing_epoch: record.fencing_epoch,
        reservation_id: record.reservation_id,
        recipient: record.recipient,
        action_sha256,
        effect_key: record.effect_key,
        billing_key: record.billing_key,
        grant_id: record.grant_id,
        grant_version: record.grant_version,
        binding_id: record.binding_id,
        binding_version: record.binding_version,
        policy_generation: record.policy_generation,
        confirmation_id: record.confirmation_id,
        actual: BudgetUsage {
            usd_micros: record.usd_micros,
            tokens: record.tokens,
            wall_time_ms: record.wall_time_ms,
            steps: u64::from(record.steps),
        },
    })
}

impl ReceiverRecord {
    fn matches_fixture(&self) -> bool {
        self.origin == PROTECTED_ORIGIN
            && self.method == PROTECTED_METHOD
            && self.path == PROTECTED_PATH
            && self.intent == PROTECTED_INTENT
            && self.body_sha256 == synthetic_body_sha256()
    }

    fn validate(&self) -> Result<[u8; 32], &'static str> {
        let valid_ids = is_clean_identifier(&self.owner_id, 256)
            && is_clean_identifier(&self.profile_id, 256)
            && is_clean_identifier(&self.rpc_method, 128)
            && is_clean_identifier(&self.operation_key, 128)
            && is_clean_identifier(&self.event_id, 256)
            && is_clean_identifier(&self.attempt_id, 256)
            && is_clean_identifier(&self.executor_id, 256)
            && is_clean_identifier(&self.reservation_id, 256)
            && is_clean_identifier(&self.recipient, 256)
            && is_clean_identifier(&self.effect_key, 256)
            && is_clean_identifier(&self.billing_key, 256)
            && is_clean_identifier(&self.grant_id, 256)
            && is_clean_identifier(&self.binding_id, 256)
            && is_clean_identifier(&self.confirmation_id, 256);
        if !valid_ids
            || self.rpc_method != TRUST_METHOD_USE
            || self.attempt_no == 0
            || self.fencing_epoch == 0
            || self.grant_version == 0
            || self.binding_version == 0
            || self.policy_generation == 0
            || !is_js_safe_u64(self.usd_micros)
            || !is_js_safe_u64(self.tokens)
            || !is_js_safe_u64(self.wall_time_ms)
            || self.origin.is_empty()
            || self.method.is_empty()
            || !self.path.starts_with('/')
            || self.intent.is_empty()
            || parse_lower_sha256_hex(&self.body_sha256).is_none()
        {
            return Err("receiver_log_corrupt");
        }
        let action_sha256 =
            parse_lower_sha256_hex(&self.action_sha256).ok_or("receiver_log_corrupt")?;
        if self.confirmation_id != expected_confirmation_id(&self.action_sha256)
            || self.recipient != format!("{}{}", self.origin, self.path)
        {
            return Err("receiver_log_corrupt");
        }
        Ok(action_sha256)
    }
}

impl LegacyReceiverRecordV1 {
    fn validate(&self) -> Result<(), &'static str> {
        let valid_ids = is_clean_identifier(&self.operation_key, 128)
            && is_clean_identifier(&self.grant_id, 256)
            && is_clean_identifier(&self.binding_id, 256)
            && is_clean_identifier(&self.confirmation_id, 256);
        if !valid_ids
            || self.grant_version == 0
            || self.binding_version == 0
            || self.policy_generation == 0
            || !is_js_safe_u64(self.usd_micros)
            || !is_js_safe_u64(self.tokens)
            || !is_js_safe_u64(self.revocation_epoch)
            || self.origin.is_empty()
            || self.method.is_empty()
            || !self.path.starts_with('/')
            || self.intent.is_empty()
            || parse_lower_sha256_hex(&self.body_sha256).is_none()
            || !is_valid_legacy_confirmation_id(&self.confirmation_id)
        {
            return Err("receiver_log_corrupt");
        }
        Ok(())
    }
}

impl LocalFileReceiver {
    pub(super) fn new(
        path: PathBuf,
        dir: PathBuf,
        exit_after_write: bool,
        lose_ack_after_write: bool,
    ) -> Self {
        Self {
            path,
            dir,
            exit_after_write,
            lose_ack_after_write,
        }
    }

    pub(super) fn deliver(
        &self,
        view: &AttemptView<'_>,
        request: &FinalAdmissionRequest,
        binding_version: u64,
        revocation_epoch: u64,
    ) -> ReceiverDelivery {
        let action_hex = to_lower_hex(&view.action_sha256);
        let confirmation_id = expected_confirmation_id(&action_hex);
        let record = ReceiverRecord {
            owner_id: request.channel.owner.user_id.clone(),
            profile_id: request.channel.profile_id.as_str().to_owned(),
            rpc_method: TRUST_METHOD_USE.to_owned(),
            operation_key: request.operation_key.as_str().to_owned(),
            event_id: view.event_id.to_owned(),
            attempt_id: view.attempt_id.to_owned(),
            attempt_no: view.attempt_no,
            executor_id: view.executor_id.to_owned(),
            fencing_epoch: view.fencing_epoch,
            reservation_id: view.reservation_id.to_owned(),
            recipient: view.recipient.to_owned(),
            action_sha256: action_hex,
            effect_key: view.effect_key.to_owned(),
            billing_key: view.billing_key.to_owned(),
            origin: request.prepared.origin.clone(),
            method: request.prepared.method.clone(),
            path: request.prepared.path.clone(),
            intent: request.prepared.operation_intent.clone(),
            body_sha256: request.prepared.body_sha256.clone(),
            grant_id: request.grant_id.clone(),
            grant_version: request.expected_grant_version,
            binding_id: request.binding_id.clone(),
            binding_version,
            usd_micros: request.request_budget.max_usd_micros,
            tokens: request.request_budget.max_tokens,
            wall_time_ms: 100,
            steps: request.request_budget.max_steps,
            policy_generation: request.expected_policy.generation,
            revocation_epoch,
            confirmation_id: confirmation_id.clone(),
        };
        let Ok(mut line) = serde_json::to_vec(&record) else {
            return Err(ResponseLost);
        };
        line.push(b'\n');

        let Ok(mut locked) = append_receiver_record(&self.path, &self.dir, &record, &line) else {
            return Err(ResponseLost);
        };
        if self.exit_after_write {
            std::process::exit(86);
        }
        if self.lose_ack_after_write {
            return Err(ResponseLost);
        }
        let claim = ReceiverAckClaim {
            owner_id: &record.owner_id,
            profile_id: &record.profile_id,
            operation_key: &record.operation_key,
            confirmation_id: &confirmation_id,
            actual_usd_micros: record.usd_micros,
            actual_tokens: record.tokens,
            actual_steps: u64::from(record.steps),
        };
        scan_locked_receiver_log(&mut locked, Some(claim.operation_key))
            .and_then(|scanned| verify_scanned_receipt(scanned, &claim))
            .map_err(|_| ResponseLost)
    }

    pub(super) fn verify_receipt(
        &self,
        claim: &ReceiverAckClaim<'_>,
    ) -> Result<VerifiedReceiverReceipt, &'static str> {
        let mut locked = open_locked_receiver_file(&self.path, false)?;
        let scanned = scan_locked_receiver_log(&mut locked, Some(claim.operation_key))?;
        verify_scanned_receipt(scanned, claim)
    }

    pub(in crate::local_profile) fn current_entry(
        &self,
        operation_key: &str,
    ) -> Option<Box<CurrentReceiverSnapshot>> {
        let ReceiverSnapshot::Loaded(entries) = self.load_snapshot().ok()? else {
            return None;
        };
        entries.into_iter().find_map(|entry| match entry {
            ReceiverSnapshotEntry::Current(record)
                if record.evidence.operation_key == operation_key && record.matches_fixture =>
            {
                Some(record)
            }
            _ => None,
        })
    }

    /// Reads and validates the entire controlled receiver log outside any SQLCipher transaction
    /// for startup snapshot reconciliation. A missing file (`NotFound`) is a valid pre-delivery
    /// state; all lock, metadata, limit, parse, and uniqueness errors fail closed.
    pub(super) fn load_snapshot(&self) -> Result<ReceiverSnapshot, &'static str> {
        let mut locked = match open_locked_receiver_file(&self.path, false) {
            Ok(locked) => locked,
            Err("receiver_receipt_missing") => return Ok(ReceiverSnapshot::Absent),
            Err(tag) => return Err(tag),
        };
        let scanned = scan_locked_receiver_log_inner(&mut locked, None, true)?;
        Ok(ReceiverSnapshot::Loaded(scanned.entries))
    }
}

#[cfg(test)]
mod tests;
