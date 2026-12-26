//! Controlled local file receiver for `bootstrap v3` (`#109`).
//!
//! Writes durable 30-field receiver records using `O_NOFOLLOW | O_NONBLOCK` and propagates both
//! file and parent-directory `fsync` errors. When reading `<profile_dir>/receiver.jsonl`, strictly
//! recognizes legacy 16-field `e23d462` records (`deny_unknown_fields`, unique JSON keys, full
//! validation, byte/record limits, and `operation_key`/`confirmation_id` uniqueness) so new
//! commands with distinct keys can still obtain verified ACKs. Legacy records are **never**
//! promoted to [`VerifiedReceiverReceipt`] and cannot authorize automatic settlement or reserve
//! release; matching legacy keys require manual reconciliation.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use guanxi_contract::{is_clean_identifier, is_js_safe_u64, parse_json_unique};
use serde::{Deserialize, Serialize};

use super::super::protected_dispatch::ReceiverDelivery;
use crate::authorization::to_lower_hex;
use crate::storage::budgets::BudgetUsage;
use crate::storage::dispatch::AttemptView;
use crate::storage::finalgate::FinalAdmissionRequest;
use crate::storage::trust::TRUST_METHOD_USE;

pub(super) const RECEIVER_FILE_NAME: &str = "receiver.jsonl";
const MAX_RECEIVER_LOG_BYTES: u64 = 256 * 1024;
const MAX_RECEIVER_RECORDS: usize = 1024;
const CONFIRMATION_ID_PREFIX: &str = "local-rx-";

pub(super) struct LocalFileReceiver {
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

enum ParsedReceiverLine {
    Current(ReceiverRecord, [u8; 32]),
    LegacyV1(LegacyReceiverRecordV1),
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

fn check_receiver_file_metadata(file: &File) -> Result<u64, &'static str> {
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
    Ok(meta.len())
}

fn sync_receiver_dir(dir: &Path) -> std::io::Result<()> {
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir)?;
    dir_file.sync_all()
}

fn write_receiver_line(path: &Path, dir: &Path, line: &[u8]) -> bool {
    let open_res = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let Ok(mut file) = open_res else {
        return false;
    };
    let Ok(file_len) = check_receiver_file_metadata(&file) else {
        return false;
    };
    if file_len.saturating_add(line.len() as u64) > MAX_RECEIVER_LOG_BYTES {
        return false;
    }
    if file.write_all(line).is_err() || file.sync_all().is_err() {
        return false;
    }
    if sync_receiver_dir(dir).is_err() {
        return false;
    }
    true
}

impl ReceiverRecord {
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

fn parse_receiver_line(line: &str) -> Result<ParsedReceiverLine, &'static str> {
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
        Ok(ParsedReceiverLine::Current(record, action_sha256))
    } else {
        let legacy: LegacyReceiverRecordV1 =
            serde_json::from_value(value).map_err(|_| "receiver_log_corrupt")?;
        legacy.validate()?;
        Ok(ParsedReceiverLine::LegacyV1(legacy))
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
            return ReceiverDelivery::ResponseLost;
        };
        line.push(b'\n');

        if !write_receiver_line(&self.path, &self.dir, &line) {
            return ReceiverDelivery::ResponseLost;
        }
        if self.exit_after_write {
            std::process::exit(86);
        }
        if self.lose_ack_after_write {
            return ReceiverDelivery::ResponseLost;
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
        match self.verify_receipt(&claim) {
            Ok(receipt) => ReceiverDelivery::Delivered { receipt },
            Err(_) => ReceiverDelivery::ResponseLost,
        }
    }

    pub(super) fn verify_receipt(
        &self,
        claim: &ReceiverAckClaim<'_>,
    ) -> Result<VerifiedReceiverReceipt, &'static str> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err("receiver_receipt_missing");
            }
            Err(_) => return Err("receiver_log_invalid"),
        };
        let file_len = check_receiver_file_metadata(&file)?;
        if file_len == 0 {
            return Err("receiver_receipt_missing");
        }
        if file_len > MAX_RECEIVER_LOG_BYTES {
            return Err("receiver_log_too_large");
        }
        let mut buf = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
        file.take(MAX_RECEIVER_LOG_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| "receiver_log_invalid")?;
        if buf.is_empty() {
            return Err("receiver_receipt_missing");
        }
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_RECEIVER_LOG_BYTES {
            return Err("receiver_log_too_large");
        }
        if !buf.ends_with(b"\n") || buf.contains(&0) {
            return Err("receiver_log_corrupt");
        }
        let text = std::str::from_utf8(&buf).map_err(|_| "receiver_log_corrupt")?;
        let body = text.strip_suffix('\n').ok_or("receiver_log_corrupt")?;
        let mut seen_op_keys = BTreeSet::new();
        let mut seen_conf_ids = BTreeSet::new();
        let mut seen_event_ids = BTreeSet::new();
        let mut seen_attempt_ids = BTreeSet::new();
        let mut matched: Option<(ReceiverRecord, [u8; 32])> = None;
        let mut legacy_matched = false;
        let mut line_count = 0usize;
        for line in body.split('\n') {
            line_count += 1;
            if line_count > MAX_RECEIVER_RECORDS {
                return Err("receiver_log_too_large");
            }
            match parse_receiver_line(line)? {
                ParsedReceiverLine::Current(record, action_sha256) => {
                    if !seen_op_keys.insert(record.operation_key.clone())
                        || !seen_conf_ids.insert(record.confirmation_id.clone())
                        || !seen_event_ids.insert(record.event_id.clone())
                        || !seen_attempt_ids.insert(record.attempt_id.clone())
                    {
                        return Err("receiver_log_ambiguous");
                    }
                    if record.operation_key == claim.operation_key {
                        matched = Some((record, action_sha256));
                    }
                }
                ParsedReceiverLine::LegacyV1(legacy) => {
                    if !seen_op_keys.insert(legacy.operation_key.clone())
                        || !seen_conf_ids.insert(legacy.confirmation_id.clone())
                    {
                        return Err("receiver_log_ambiguous");
                    }
                    if legacy.operation_key == claim.operation_key {
                        legacy_matched = true;
                    }
                }
            }
        }
        let Some((record, action_sha256)) = matched else {
            return Err(if legacy_matched {
                "receiver_receipt_legacy_manual_reconcile"
            } else {
                "receiver_receipt_missing"
            });
        };
        if record.owner_id != claim.owner_id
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = std::env::temp_dir().join(format!("gx-rx-unit-{tag}-{pid}-{nanos}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp receiver dir");
            Self(dir)
        }

        fn rx_path(&self) -> PathBuf {
            self.0.join(RECEIVER_FILE_NAME)
        }

        fn receiver(&self) -> LocalFileReceiver {
            LocalFileReceiver::new(self.rx_path(), self.0.clone(), false, false)
        }

        fn write_lines(&self, lines: &[String]) {
            let path = self.rx_path();
            let _ = std::fs::remove_file(&path);
            let mut out = Vec::new();
            for line in lines {
                out.extend_from_slice(line.as_bytes());
                out.push(b'\n');
            }
            std::fs::write(&path, out).expect("write receiver.jsonl");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod receiver.jsonl");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn legacy_json(op_key: &str, conf_suffix_hex16: &str, revocation_epoch: u64) -> String {
        serde_json::json!({
            "operation_key": op_key,
            "origin": "https://local-test.example",
            "method": "POST",
            "path": "/local-test/protected/submit",
            "intent": "submit:SyntheticProtectedAction",
            "body_sha256": "a".repeat(64),
            "grant_id": "local-test-root-grant-1",
            "grant_version": 1,
            "binding_id": "local-test-domain-binding-1",
            "binding_version": 1,
            "usd_micros": 10_000,
            "tokens": 1_000,
            "steps": 1,
            "policy_generation": 1,
            "revocation_epoch": revocation_epoch,
            "confirmation_id": format!("{CONFIRMATION_ID_PREFIX}{conf_suffix_hex16}"),
        })
        .to_string()
    }

    fn current_json(op_key: &str, conf_suffix_hex16: &str, event_suffix: &str) -> String {
        let action_sha = format!("{conf_suffix_hex16}{}", "b".repeat(48));
        serde_json::json!({
            "owner_id": "testsubject1",
            "profile_id": "local-test-unit01",
            "rpc_method": TRUST_METHOD_USE,
            "operation_key": op_key,
            "event_id": format!("evt-{event_suffix}"),
            "attempt_id": format!("att-{event_suffix}"),
            "attempt_no": 1,
            "executor_id": "local-test-executor-1",
            "fencing_epoch": 1,
            "reservation_id": format!("rsv-{event_suffix}"),
            "recipient": "https://local-test.example/local-test/protected/submit",
            "action_sha256": action_sha,
            "effect_key": format!("eff-{event_suffix}"),
            "billing_key": format!("bill-{event_suffix}"),
            "origin": "https://local-test.example",
            "method": "POST",
            "path": "/local-test/protected/submit",
            "intent": "submit:SyntheticProtectedAction",
            "body_sha256": "a".repeat(64),
            "grant_id": "local-test-root-grant-1",
            "grant_version": 1,
            "binding_id": "local-test-domain-binding-1",
            "binding_version": 1,
            "usd_micros": 10_000,
            "tokens": 1_000,
            "wall_time_ms": 100,
            "steps": 1,
            "policy_generation": 1,
            "revocation_epoch": 0,
            "confirmation_id": format!("{CONFIRMATION_ID_PREFIX}{conf_suffix_hex16}"),
        })
        .to_string()
    }

    fn claim<'a>(op_key: &'a str, conf_id: &'a str) -> ReceiverAckClaim<'a> {
        ReceiverAckClaim {
            owner_id: "testsubject1",
            profile_id: "local-test-unit01",
            operation_key: op_key,
            confirmation_id: conf_id,
            actual_usd_micros: 10_000,
            actual_tokens: 1_000,
            actual_steps: 1,
        }
    }

    #[test]
    fn legacy_v1_strict_record_allows_new_current_ack_and_rejects_legacy_manual_reconcile() {
        let dir = TempDir::new("mixed-ok");
        let legacy = legacy_json("opk-legacy-01", "0123456789abcdef", 0);
        let current = current_json("opk-current-02", "fedcba9876543210", "02");
        dir.write_lines(&[legacy, current]);

        let rx = dir.receiver();
        let new_conf = "local-rx-fedcba9876543210";
        let receipt = rx
            .verify_receipt(&claim("opk-current-02", new_conf))
            .expect("current receipt must verify alongside strict legacy v1 record");
        assert_eq!(receipt.operation_key(), "opk-current-02");
        assert_eq!(receipt.confirmation_id(), new_conf);
        assert_eq!(receipt.policy_generation(), 1);

        let old_conf = "local-rx-0123456789abcdef";
        assert_eq!(
            rx.verify_receipt(&claim("opk-legacy-01", old_conf)).err(),
            Some("receiver_receipt_legacy_manual_reconcile")
        );
        assert_eq!(
            rx.verify_receipt(&claim("opk-absent-03", new_conf)).err(),
            Some("receiver_receipt_missing")
        );
    }

    #[test]
    fn legacy_v1_negative_formats_fail_closed() {
        let dir = TempDir::new("mixed-neg");
        let valid_current = current_json("opk-current-02", "fedcba9876543210", "02");
        let new_conf = "local-rx-fedcba9876543210";
        let base_legacy = legacy_json("opk-legacy-01", "0123456789abcdef", 0);

        let mut extra: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        extra["unexpected"] = serde_json::json!(1);

        let mut missing_rev: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        missing_rev
            .as_object_mut()
            .expect("obj")
            .remove("revocation_epoch");

        let mut bad_type: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        bad_type["grant_version"] = serde_json::json!("1");

        let mut zero_grant: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        zero_grant["grant_version"] = serde_json::json!(0);

        let mut zero_binding: serde_json::Value =
            serde_json::from_str(&base_legacy).expect("parse");
        zero_binding["binding_version"] = serde_json::json!(0);

        let mut zero_policy: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        zero_policy["policy_generation"] = serde_json::json!(0);

        let mut bad_body: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        bad_body["body_sha256"] = serde_json::json!("not-a-sha256");

        let mut bad_path: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        bad_path["path"] = serde_json::json!("relative/path");

        let mut empty_origin: serde_json::Value =
            serde_json::from_str(&base_legacy).expect("parse");
        empty_origin["origin"] = serde_json::json!("");

        let mut upper_conf: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        upper_conf["confirmation_id"] = serde_json::json!("local-rx-0123456789ABCDEF");

        let mut short_conf: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        short_conf["confirmation_id"] = serde_json::json!("local-rx-0123456789abcde");

        let mut long_conf: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        long_conf["confirmation_id"] = serde_json::json!("local-rx-0123456789abcdef0");

        let mut prefix_conf: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
        prefix_conf["confirmation_id"] = serde_json::json!("other-rx-0123456789abcdef");

        let dup_key = format!("{{\"usd_micros\":1,{}", &base_legacy[1..]);
        let bad_current = serde_json::json!({ "attempt_id": "att-bad" }).to_string();

        let bad_lines = [
            extra.to_string(),
            missing_rev.to_string(),
            bad_type.to_string(),
            zero_grant.to_string(),
            zero_binding.to_string(),
            zero_policy.to_string(),
            bad_body.to_string(),
            bad_path.to_string(),
            empty_origin.to_string(),
            upper_conf.to_string(),
            short_conf.to_string(),
            long_conf.to_string(),
            prefix_conf.to_string(),
            dup_key,
            bad_current,
            r#"{"format":"unknown","v":2}"#.to_owned(),
            "[]".to_owned(),
        ];

        let rx = dir.receiver();
        for (idx, bad) in bad_lines.iter().enumerate() {
            dir.write_lines(&[bad.clone(), valid_current.clone()]);
            assert_eq!(
                rx.verify_receipt(&claim("opk-current-02", new_conf)).err(),
                Some("receiver_log_corrupt"),
                "case {idx} must reject corrupt line: {bad}"
            );
        }
    }

    #[test]
    fn legacy_v1_counts_toward_uniqueness_full_scan_and_record_limit() {
        let dir = TempDir::new("mixed-lim");
        let rx = dir.receiver();

        // 1. Legacy + current sharing operation_key -> ambiguous.
        dir.write_lines(&[
            legacy_json("opk-same-01", "1111111111111111", 0),
            current_json("opk-same-01", "2222222222222222", "01"),
        ]);
        assert_eq!(
            rx.verify_receipt(&claim("opk-same-01", "local-rx-2222222222222222"))
                .err(),
            Some("receiver_log_ambiguous")
        );

        // 2. Legacy + current sharing confirmation_id -> ambiguous.
        dir.write_lines(&[
            legacy_json("opk-old-01", "3333333333333333", 0),
            current_json("opk-new-02", "3333333333333333", "02"),
        ]);
        assert_eq!(
            rx.verify_receipt(&claim("opk-new-02", "local-rx-3333333333333333"))
                .err(),
            Some("receiver_log_ambiguous")
        );

        // 3. Two legacy records sharing confirmation_id or operation_key -> ambiguous.
        dir.write_lines(&[
            legacy_json("opk-old-01", "4444444444444444", 0),
            legacy_json("opk-old-02", "4444444444444444", 0),
            current_json("opk-new-03", "5555555555555555", "03"),
        ]);
        assert_eq!(
            rx.verify_receipt(&claim("opk-new-03", "local-rx-5555555555555555"))
                .err(),
            Some("receiver_log_ambiguous")
        );

        // 4. Corrupt line after a matching legacy line is still detected.
        dir.write_lines(&[
            legacy_json("opk-old-01", "6666666666666666", 0),
            r#"{"corrupt":true}"#.to_owned(),
        ]);
        assert_eq!(
            rx.verify_receipt(&claim("opk-old-01", "local-rx-6666666666666666"))
                .err(),
            Some("receiver_log_corrupt")
        );

        // 5. Byte limit MAX_RECEIVER_LOG_BYTES (256 KiB) fails closed for legacy + current logs.
        // 1024 valid `legacy_json` lines already exceed MAX_RECEIVER_LOG_BYTES (~400 KiB > 256 KiB),
        // so this test hits only `file_len > MAX_RECEIVER_LOG_BYTES` and does not reach the
        // `line_count > MAX_RECEIVER_RECORDS` branch.
        let mut lines = Vec::with_capacity(MAX_RECEIVER_RECORDS + 1);
        for i in 0..MAX_RECEIVER_RECORDS {
            lines.push(legacy_json(
                &format!("opk-l-{i:04}"),
                &format!("{i:016x}"),
                0,
            ));
        }
        lines.push(current_json("opk-last", "abcdef0123456789", "last"));
        dir.write_lines(&lines);
        assert_eq!(
            rx.verify_receipt(&claim("opk-last", "local-rx-abcdef0123456789"))
                .err(),
            Some("receiver_log_too_large")
        );
    }

    #[test]
    fn write_receiver_line_uses_nonblock_and_propagates_dir_fsync_error() {
        let dir = TempDir::new("write-hard");
        let path = dir.rx_path();
        let line = b"{\"ok\":true}\n";

        // 1. FIFO without reader returns false immediately under O_NONBLOCK.
        let c_path = CString::new(path.as_os_str().as_bytes()).expect("c path");
        // SAFETY: `c_path` is a valid NUL-terminated path and mode 0o600 is valid.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
        assert!(!write_receiver_line(&path, &dir.0, line));
        std::fs::remove_file(&path).expect("remove fifo");

        // 2. Symlink rejected by O_NOFOLLOW.
        let target = dir.0.join("target.jsonl");
        std::fs::write(&target, b"").expect("write target");
        symlink(&target, &path).expect("symlink");
        assert!(!write_receiver_line(&path, &dir.0, line));
        std::fs::remove_file(&path).expect("remove symlink");

        // 3. Missing parent dir causes sync_receiver_dir failure; error MUST NOT be ignored.
        let missing_dir = dir.0.join("missing-dir");
        assert!(!write_receiver_line(&path, &missing_dir, line));
        assert!(path.exists());

        // 4. Valid write into existing dir succeeds.
        assert!(write_receiver_line(&path, &dir.0, line));
    }
}
