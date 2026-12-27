//! Isolated #93 reaction profile. The observer only records on the measuring thread.

use super::*;
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, EgressZone, PolicyEffect, PolicyRequestContext, TaintLevel,
    TrustLevel,
};
use guanxi_contract::task_handoff::TaskId;
use serde::Serialize;
use serde_json::json;
use std::cell::Cell;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

// Use the same PRNG and process telemetry as cedar_bench. Its artifact writers are example-only.
#[path = "../../examples/cedar_bench/metrics.rs"]
#[allow(dead_code)]
mod metrics;

const NOW_MS: u64 = 1_766_500_000_000;
const SEED: u64 = 20261223;
const REPEATS: usize = 3;
const SAMPLES: usize = 1000;
const OVERFLOW_RULE: &str = "forbid_reaction_overflow";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Warning {
    Insert,
    Update,
}

#[derive(Clone, Copy, Default)]
struct Points {
    detected: Option<Instant>,
    warning: Option<(Warning, Instant)>,
}

thread_local! {
    static OBSERVATION: Cell<Option<Points>> = const { Cell::new(None) };
}

pub(super) fn detected() {
    let at = Instant::now();
    if let Some(mut points) = OBSERVATION.get() {
        points.detected.get_or_insert(at);
        OBSERVATION.set(Some(points));
    }
}

pub(super) fn warned(kind: Warning) {
    let at = Instant::now();
    if let Some(mut points) = OBSERVATION.get() {
        assert!(points.warning.replace((kind, at)).is_none());
        OBSERVATION.set(Some(points));
    }
}

fn fixture() -> (Arc<PolicyStore>, PolicyEvalRequest, String) {
    let key = SecretKey::new(vec![42; 32]).unwrap();
    let config = standard_trusted_policy_config("bench", "reaction", key.clone(), NOW_MS, 60_000);
    let mut bundle = standard_policy_bundle_candidate(
        "reaction-v1",
        1,
        "bench",
        "reaction",
        &key,
        NOW_MS - 1,
        NOW_MS + 59_999,
    );
    bundle.policies.push(PolicyDocument {
        id: OVERFLOW_RULE.to_owned(),
        source: r#"forbid(principal, action == Guanxi::Action::"file.read", resource) when { context.grant_max_trust_rank + 1 < 0 };"#.to_owned(),
    });
    let digest = compute_bundle_sha256(&bundle);
    bundle.declared_sha256 = to_lower_hex(&digest);
    bundle.origin_signature_hex = compute_bundle_signature_hex(&key, &digest);
    let example = bundle
        .examples
        .iter()
        .find(|e| e.id == "allow_readonly_clean")
        .unwrap();
    let mut extra_context = example.context_json.as_object().unwrap().clone();
    // The adapter derives these fields from the envelope and rejects overrides.
    for field in [
        "effective_taint",
        "taint",
        "full_access",
        "trust_level",
        "action_class",
        "egress_zone",
        "target_resource",
        "canonical_target_path",
    ] {
        extra_context.remove(field);
    }
    let request = PolicyEvalRequest {
        envelope: ActionEnvelope {
            action_id: example.action_id.clone(),
            task_id: TaskId::new("reaction").unwrap(),
            action_class: ActionClass::ReadOnly,
            required_trust: TrustLevel::L0,
            target_resource: "/work/file.txt".to_owned(),
            vault_refs: vec![],
            context: PolicyRequestContext {
                grant_id: None,
                web_tainted: false,
                taint_level: TaintLevel::CleanUserIntent,
                egress_zone: EgressZone::ZeroEgress,
                worktree_path: None,
                canonical_target_path: Some("/work/file.txt".to_owned()),
                peer_id: None,
                target_origin: None,
                sensitivity_class: None,
                input_field_hint: None,
                input_text_preview: None,
            },
            action_sha256: to_lower_hex(&sha256_bytes(b"reaction")),
        },
        scope: "files".to_owned(),
        principal_type: example.principal_type.clone(),
        principal_id: example.principal_id.clone(),
        action_type: example.action_type.clone(),
        action_id: example.action_id.clone(),
        resource_type: example.resource_type.clone(),
        resource_id: example.resource_id.clone(),
        extra_context,
        entities_json: None,
        taint_fact_present: true,
        expected_generation: Some(1),
        deadline_ms: None,
        mode: AuthorizationMode::Standard,
        effect_state: EffectState::NotStarted,
        human_approved: false,
        model_vote_allow: false,
    };
    let store = Arc::new(PolicyStore::new_in_memory());
    let validated = stage_and_validate(&config, bundle).unwrap();
    store.publish(validated, NOW_MS).unwrap();
    (store, request, to_lower_hex(&digest))
}

fn prepare(
    store: &Arc<PolicyStore>,
    request: &PolicyEvalRequest,
    warning: Warning,
) -> (CedarAuthorizer, Arc<InMemoryAuditSink>) {
    let sink = Arc::new(InMemoryAuditSink::new(1));
    let authorizer = CedarAuthorizer::new(store.clone(), sink.clone());
    if warning == Warning::Update {
        let first = authorizer.evaluate(request, NOW_MS);
        assert_eq!(first.code, PolicyOutcomeCode::EvaluationFault);
        assert!(!first.allow_execution);
        assert_eq!(first.audit_event.unwrap().repeat_count, 1);
    }
    (authorizer, sink)
}

#[derive(Serialize)]
struct Sample {
    case: PolicyErrorClass,
    warning: Warning,
    repeat_idx: usize,
    seq: usize,
    policy_code: &'static str,
    effect: String,
    allow_execution: bool,
    error_class: PolicyErrorClass,
    cedar_raw_decision: Option<&'static str>,
    error_count: usize,
    event_id: u64,
    repeat_count: u64,
    detected_at_ns: u64,
    warning_at_ns: u64,
    response_at_ns: u64,
    warning_ns: u64,
    response_ns: u64,
}

fn sample(
    (authorizer, sink): (CedarAuthorizer, Arc<InMemoryAuditSink>),
    request: &PolicyEvalRequest,
    case: PolicyErrorClass,
    expected_warning: Warning,
    repeat_idx: usize,
    seq: usize,
    start: Instant,
) -> Sample {
    OBSERVATION.set(Some(Points::default()));
    let out = authorizer.evaluate(request, NOW_MS);
    let response = Instant::now();
    let points = OBSERVATION.take().unwrap();
    let detected = points.detected.expect("missing defect detection");
    let (warning, queued) = points.warning.expect("missing warning");
    assert_eq!(warning, expected_warning);
    assert!(start <= detected && detected < queued && queued < response);
    let offset = |at: Instant| u64::try_from(at.duration_since(start).as_nanos()).unwrap();

    assert_eq!(out.code, PolicyOutcomeCode::EvaluationFault);
    assert_eq!(out.decision.effect, PolicyEffect::Deny);
    assert!(!out.allow_execution);
    assert!(out.port_error.is_some() && out.warning_queued_us.is_some());
    assert_eq!(out.error_class, Some(case));
    let overflow = case == PolicyErrorClass::IntegerOverflow;
    assert_eq!(
        out.cedar_raw_decision,
        overflow.then_some(RawDecisionKind::Allow)
    );
    assert_eq!(out.error_count, usize::from(overflow));
    let event = out.audit_event.unwrap();
    assert_eq!(event.error_class, case);
    assert_eq!(
        event.policy_id.as_deref(),
        overflow.then_some(OVERFLOW_RULE)
    );
    assert_eq!(event.event_id, 1);
    assert_eq!(
        event.repeat_count,
        if warning == Warning::Insert { 1 } else { 2 }
    );
    assert_eq!(sink.events(), std::slice::from_ref(&event));
    assert_eq!(sink.total_occurrences(), event.repeat_count);
    assert_eq!(sink.evicted_events(), 0);

    let detected_at_ns = offset(detected);
    let warning_at_ns = offset(queued);
    let response_at_ns = offset(response);
    Sample {
        case,
        warning,
        repeat_idx,
        seq,
        policy_code: out.code.as_str(),
        effect: format!("{:?}", out.decision.effect),
        allow_execution: out.allow_execution,
        error_class: out.error_class.unwrap(),
        cedar_raw_decision: out.cedar_raw_decision.map(|raw| match raw {
            RawDecisionKind::Allow => "Allow",
            RawDecisionKind::Deny => "Deny",
        }),
        error_count: out.error_count,
        event_id: event.event_id,
        repeat_count: event.repeat_count,
        detected_at_ns,
        warning_at_ns,
        response_at_ns,
        warning_ns: warning_at_ns - detected_at_ns,
        response_ns: response_at_ns - detected_at_ns,
    }
}

fn inputs(base: &PolicyEvalRequest) -> [(PolicyErrorClass, PolicyEvalRequest); 2] {
    let mut overflow = base.clone();
    overflow
        .extra_context
        .insert("grant_max_trust_rank".to_owned(), json!(i64::MAX));
    let mut missing = base.clone();
    missing.taint_fact_present = false;
    [
        (PolicyErrorClass::IntegerOverflow, overflow),
        (PolicyErrorClass::MissingRequiredFact, missing),
    ]
}

#[test]
fn observes_both_failures_and_both_warning_paths() {
    let (store, base, _) = fixture();
    let control = CedarAuthorizer::new(store.clone(), Arc::new(InMemoryAuditSink::default()));
    assert_eq!(
        control.evaluate(&base, NOW_MS).code,
        PolicyOutcomeCode::Allow
    );
    for (case, request) in inputs(&base) {
        for warning in [Warning::Insert, Warning::Update] {
            let probe = prepare(&store, &request, warning);
            sample(probe, &request, case, warning, 0, 0, Instant::now());
        }
    }
}

#[test]
#[ignore = "opt-in #93 profile, run with bench/cedar_reaction.py"]
fn measure() {
    if cfg!(debug_assertions) {
        panic!("use --release");
    }
    let dir = PathBuf::from(std::env::var_os("GUANXI_REACTION_OUT").expect("output directory"));
    let (store, base, bundle_sha256) = fixture();
    let inputs = inputs(&base);
    let mut series = Vec::new();
    let mut rng = metrics::SplitMix64::new(SEED);
    let mut samples = BufWriter::new(File::create_new(dir.join("samples.ndjson")).unwrap());
    for repeat_idx in 0..REPEATS {
        let mut order = [
            (0, Warning::Insert),
            (0, Warning::Update),
            (1, Warning::Insert),
            (1, Warning::Update),
        ];
        rng.shuffle(&mut order);
        for (index, warning) in order {
            let (case, request) = &inputs[index];
            for seq in 0..metrics::DEFAULT_WARMUP_ITERS {
                let probe = prepare(&store, request, warning);
                sample(
                    probe,
                    request,
                    *case,
                    warning,
                    repeat_idx,
                    seq,
                    Instant::now(),
                );
            }
            let probes: Vec<_> = (0..SAMPLES)
                .map(|_| prepare(&store, request, warning))
                .collect();
            let mut rows = Vec::with_capacity(SAMPLES);
            let before = metrics::sample_resource_usage();
            let start = Instant::now();
            for (seq, probe) in probes.into_iter().enumerate() {
                rows.push(sample(
                    probe, request, *case, warning, repeat_idx, seq, start,
                ));
            }
            let wall_ns = metrics::elapsed_ns(start);
            let after = metrics::sample_resource_usage();
            let (cpu_user_us, cpu_sys_us) = metrics::cpu_delta_us(before, after);
            for row in rows {
                serde_json::to_writer(&mut samples, &row).unwrap();
                samples.write_all(b"\n").unwrap();
            }
            series.push(json!({
                "case": case,
                "warning": warning,
                "repeat_idx": repeat_idx,
                "wall_ns": wall_ns,
                "cpu_user_us": cpu_user_us,
                "cpu_sys_us": cpu_sys_us,
                "rss_peak_bytes": after.rss_peak_bytes,
            }));
        }
    }
    samples.flush().unwrap();

    let manifest = json!({
        "schema_version": "guanxi.cedar-reaction.v1",
        "cedar_policy_version": metrics::CEDAR_POLICY_VERSION,
        "workers": 1,
        "warmup_iters": metrics::DEFAULT_WARMUP_ITERS,
        "repeats": REPEATS,
        "samples_per_series": SAMPLES,
        "seed": SEED,
        "schema_sha256": to_lower_hex(&sha256_bytes(STANDARD_CEDAR_SCHEMA_V1.as_bytes())),
        "bundle_sha256": bundle_sha256,
        "rule_count": 17,
        "inputs": {
            "action": base.action_id,
            "scope": base.scope,
            "integer_overflow": {
                "taint_fact_present": inputs[0].1.taint_fact_present,
                "grant_max_trust_rank": inputs[0].1.extra_context["grant_max_trust_rank"],
            },
            "missing_required_fact": {
                "taint_fact_present": inputs[1].1.taint_fact_present,
                "grant_max_trust_rank": inputs[1].1.extra_context["grant_max_trust_rank"],
            },
        },
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "os_version": metrics::detect_os_version(),
        "cpu_count": metrics::cpu_count(),
        "ram_bytes": metrics::total_ram_bytes(),
        "series": series,
    });
    let file = File::create_new(dir.join("measurements.json")).unwrap();
    serde_json::to_writer(file, &manifest).unwrap();
}
