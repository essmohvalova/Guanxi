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

    let mut zero_binding: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
    zero_binding["binding_version"] = serde_json::json!(0);

    let mut zero_policy: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
    zero_policy["policy_generation"] = serde_json::json!(0);

    let mut bad_body: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
    bad_body["body_sha256"] = serde_json::json!("not-a-sha256");

    let mut bad_path: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
    bad_path["path"] = serde_json::json!("relative/path");

    let mut empty_origin: serde_json::Value = serde_json::from_str(&base_legacy).expect("parse");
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

fn make_record(op_key: &str, conf_suffix_hex16: &str, event_suffix: &str) -> ReceiverRecord {
    let json = current_json(op_key, conf_suffix_hex16, event_suffix);
    serde_json::from_str(&json).expect("valid ReceiverRecord")
}

fn append_record(
    dir: &TempDir,
    sync_dir: &Path,
    record: &ReceiverRecord,
) -> Result<LockedReceiverFile, &'static str> {
    let mut line = serde_json::to_vec(record).expect("serialize record");
    line.push(b'\n');
    append_receiver_record(&dir.rx_path(), sync_dir, record, &line)
}

#[test]
fn append_and_verify_ack_single_path_and_conflict_no_write() {
    let dir = TempDir::new("append-dup");
    let rx = dir.receiver();
    let rec1 = make_record("opk-cur-01", "0123456789abcdef", "01");

    // Normal append + round-trip verification on the same locked descriptor.
    let mut locked = append_record(&dir, &dir.0, &rec1).expect("initial append");
    let c1 = claim("opk-cur-01", "local-rx-0123456789abcdef");
    let verified = scan_locked_receiver_log(&mut locked, Some(c1.operation_key))
        .and_then(|s| verify_scanned_receipt(s, &c1))
        .expect("verify on same locked fd");
    assert_eq!(verified.operation_key(), "opk-cur-01");
    drop(locked);
    assert!(rx.verify_receipt(&c1).is_ok());

    let before = std::fs::read(dir.rx_path()).expect("read before conflicts");
    let base = || make_record("opk-cur-02", "fedcba9876543210", "02");

    // Every uniqueness key conflict is rejected before append without altering the log.
    let mut dup_op = base();
    dup_op.operation_key = rec1.operation_key.clone();
    let mut dup_conf = base();
    dup_conf.action_sha256 = rec1.action_sha256.clone();
    dup_conf.confirmation_id = rec1.confirmation_id.clone();
    let mut dup_evt = base();
    dup_evt.event_id = rec1.event_id.clone();
    let mut dup_att = base();
    dup_att.attempt_id = rec1.attempt_id.clone();
    let mut dup_rsv = base();
    dup_rsv.reservation_id = rec1.reservation_id.clone();
    let mut dup_eff = base();
    dup_eff.effect_key = rec1.effect_key.clone();
    let mut dup_bill = base();
    dup_bill.billing_key = rec1.billing_key.clone();
    for (name, cand) in [
        ("operation_key", dup_op),
        ("confirmation_id", dup_conf),
        ("event_id", dup_evt),
        ("attempt_id", dup_att),
        ("reservation_id", dup_rsv),
        ("effect_key", dup_eff),
        ("billing_key", dup_bill),
    ] {
        assert_eq!(
            append_record(&dir, &dir.0, &cand).err(),
            Some("receiver_log_ambiguous"),
            "{name} conflict must fail before append"
        );
        assert_eq!(
            std::fs::read(dir.rx_path()).expect("read after conflict"),
            before,
            "{name} conflict must not modify receiver.jsonl"
        );
    }

    // Legacy v1 conflicts also reject before append without modifying the log.
    dir.write_lines(&[legacy_json("opk-leg-01", "1111111111111111", 0)]);
    let leg_before = std::fs::read(dir.rx_path()).expect("read legacy before");
    let mut leg_dup_op = base();
    leg_dup_op.operation_key = "opk-leg-01".to_owned();
    let mut leg_dup_conf = base();
    leg_dup_conf.action_sha256 = format!("1111111111111111{}", "c".repeat(48));
    leg_dup_conf.confirmation_id = "local-rx-1111111111111111".to_owned();
    for cand in [leg_dup_op, leg_dup_conf] {
        assert_eq!(
            append_record(&dir, &dir.0, &cand).err(),
            Some("receiver_log_ambiguous")
        );
        assert_eq!(
            std::fs::read(dir.rx_path()).expect("read legacy after"),
            leg_before
        );
    }
    assert_eq!(
        rx.verify_receipt(&claim("opk-leg-01", "local-rx-1111111111111111"))
            .err(),
        Some("receiver_receipt_legacy_manual_reconcile")
    );
}

#[test]
fn append_refuses_corrupt_limits_and_lock_without_modifying_log() {
    let dir = TempDir::new("append-guard");
    let path = dir.rx_path();
    let rx = dir.receiver();
    let rec = make_record("opk-cur-02", "fedcba9876543210", "02");

    // 1. Corrupt logs are never modified by append.
    for raw in [
        b"{\"corrupt\":true}".as_slice(),
        b"{\"corrupt\":true}\n".as_slice(),
        b"{\"ok\":true}\0\n".as_slice(),
    ] {
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, raw).expect("write corrupt");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod corrupt");
        assert_eq!(
            append_record(&dir, &dir.0, &rec).err(),
            Some("receiver_log_corrupt")
        );
        assert_eq!(std::fs::read(&path).expect("read corrupt"), raw);
    }

    // 2. Append that would cross MAX_RECEIVER_LOG_BYTES is refused without modification.
    let mut filler = Vec::new();
    let mut idx = 0usize;
    loop {
        let line = legacy_json(&format!("opk-f-{idx:04}"), &format!("{idx:016x}"), 0);
        if filler.len() + line.len() + 1 + 50 > MAX_RECEIVER_LOG_BYTES as usize {
            break;
        }
        filler.extend_from_slice(line.as_bytes());
        filler.push(b'\n');
        idx += 1;
    }
    std::fs::write(&path, &filler).expect("write near-full");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod near-full");
    assert_eq!(
        append_record(&dir, &dir.0, &rec).err(),
        Some("receiver_log_too_large")
    );
    assert_eq!(std::fs::read(&path).expect("read near-full"), filler);

    // 3. Record-count limit branch enforced explicitly before append.
    let full_idx = ReceiverLogIndex {
        line_count: MAX_RECEIVER_RECORDS,
        ..ReceiverLogIndex::default()
    };
    assert_eq!(
        full_idx.check_append_limits(100, 10),
        Err("receiver_log_too_large")
    );

    // 4. Exclusive non-blocking lock contention returns receiver_log_busy without modifying log.
    dir.write_lines(&[]);
    let ext = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open ext");
    ext.try_lock().expect("lock independent descriptor");
    assert_eq!(
        append_record(&dir, &dir.0, &rec).err(),
        Some("receiver_log_busy")
    );
    assert_eq!(
        rx.verify_receipt(&claim("opk-cur-02", "local-rx-fedcba9876543210"))
            .err(),
        Some("receiver_log_busy")
    );
    assert!(std::fs::read(&path).expect("read locked").is_empty());
    drop(ext);
    assert!(append_record(&dir, &dir.0, &rec).is_ok());
}

#[test]
fn append_receiver_record_uses_nonblock_and_propagates_dir_fsync_error() {
    let dir = TempDir::new("write-hard");
    let path = dir.rx_path();
    let rec = make_record("opk-cur-01", "0123456789abcdef", "01");

    // 1. FIFO without reader fails immediately under O_NONBLOCK.
    let c_path = CString::new(path.as_os_str().as_bytes()).expect("c path");
    // SAFETY: `c_path` is a valid NUL-terminated path and mode 0o600 is valid.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
    assert_eq!(
        append_record(&dir, &dir.0, &rec).err(),
        Some("receiver_log_invalid")
    );
    std::fs::remove_file(&path).expect("remove fifo");

    // 2. Symlink rejected by O_NOFOLLOW.
    let target = dir.0.join("target.jsonl");
    std::fs::write(&target, b"").expect("write target");
    symlink(&target, &path).expect("symlink");
    assert_eq!(
        append_record(&dir, &dir.0, &rec).err(),
        Some("receiver_log_invalid")
    );
    std::fs::remove_file(&path).expect("remove symlink");

    // 3. Hardlink rejected by nlink != 1.
    std::fs::hard_link(&target, &path).expect("hardlink");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod hardlink");
    assert_eq!(
        append_record(&dir, &dir.0, &rec).err(),
        Some("receiver_log_invalid")
    );
    std::fs::remove_file(&path).expect("remove hardlink");

    // 4. Loose permissions rejected before append.
    std::fs::write(&path, b"").expect("write loose");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert_eq!(
        append_record(&dir, &dir.0, &rec).err(),
        Some("receiver_log_invalid")
    );
    std::fs::remove_file(&path).expect("remove loose");

    // 5. Missing parent dir causes sync_receiver_dir failure; error MUST NOT be ignored.
    let missing_dir = dir.0.join("missing-dir");
    assert_eq!(
        append_record(&dir, &missing_dir, &rec).err(),
        Some("receiver_log_io")
    );
    assert!(path.exists());
    std::fs::remove_file(&path).expect("remove partial");

    // 6. Valid append into existing dir succeeds.
    assert!(append_record(&dir, &dir.0, &rec).is_ok());
}

#[test]
fn load_snapshot_covers_absent_empty_mixed_and_read_errors() {
    let dir = TempDir::new("snap-load");
    let rx = dir.receiver();

    // 1. Missing receiver.jsonl is a valid pre-delivery state.
    assert!(matches!(rx.load_snapshot(), Ok(ReceiverSnapshot::Absent)));

    // 2. Empty file loads zero entries.
    dir.write_lines(&[]);
    assert!(matches!(
        rx.load_snapshot(),
        Ok(ReceiverSnapshot::Loaded(entries)) if entries.is_empty()
    ));

    // 3. Valid mixed legacy + current entries are returned intact.
    let legacy = legacy_json("opk-legacy-01", "0123456789abcdef", 0);
    let current = current_json("opk-current-02", "fedcba9876543210", "02");
    dir.write_lines(&[legacy, current]);
    let loaded = rx.load_snapshot().expect("load mixed snapshot");
    match loaded {
        ReceiverSnapshot::Loaded(entries) => {
            assert_eq!(entries.len(), 2);
            assert!(matches!(
                &entries[0],
                ReceiverSnapshotEntry::Legacy(leg)
                    if leg.operation_key == "opk-legacy-01"
                        && leg.confirmation_id == "local-rx-0123456789abcdef"
                        && leg.usd_micros == 10_000
                        && leg.tokens == 1_000
                        && leg.steps == 1
            ));
            assert!(matches!(
                &entries[1],
                ReceiverSnapshotEntry::Current(cur)
                    if cur.evidence.operation_key == "opk-current-02"
                        && cur.event_id == "evt-02"
                        && cur.attempt_id == "att-02"
                        && cur.evidence.confirmation_id == "local-rx-fedcba9876543210"
                        && cur.evidence.usd_micros == 10_000
            ));
        }
        ReceiverSnapshot::Absent => panic!("expected Loaded"),
    }

    // 4. Corrupt line fails closed.
    dir.write_lines(&[r#"{"bad":true}"#.to_owned()]);
    assert_eq!(rx.load_snapshot().err(), Some("receiver_log_corrupt"));

    // 5. Duplicate operation_key across legacy + current fails closed.
    dir.write_lines(&[
        legacy_json("opk-dup-01", "1111111111111111", 0),
        current_json("opk-dup-01", "2222222222222222", "01"),
    ]);
    assert_eq!(rx.load_snapshot().err(), Some("receiver_log_ambiguous"));

    // 6. Busy lock fails closed without blocking.
    dir.write_lines(&[current_json("opk-busy-01", "3333333333333333", "01")]);
    let lock_holder = std::fs::OpenOptions::new()
        .read(true)
        .open(dir.rx_path())
        .expect("open lock holder");
    lock_holder.try_lock().expect("acquire exclusive lock");
    assert_eq!(rx.load_snapshot().err(), Some("receiver_log_busy"));
    drop(lock_holder);
}
