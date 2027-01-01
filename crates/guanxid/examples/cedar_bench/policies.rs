//! Synthetic Cedar schemas, `#85` 16-rule bundle loader, and `16/32/64/128/512/1024`
//! policy-shape generators with strict validation and canonical SHA-256 digests.

use std::str::FromStr;
use std::sync::Arc;

use cedar_policy::{
    Context, Entities, EntityId, EntityTypeName, EntityUid, Policy, PolicyId, PolicySet, Request,
    Schema, ValidationMode, Validator,
};
use guanxid::authorization::{
    compute_bundle_sha256, compute_bundle_signature_hex, sha256_bytes, stage_and_validate,
    standard_policy_bundle_candidate, standard_policy_documents_v1, standard_trusted_policy_config,
    to_lower_hex, ExpectedDecision, PolicyBundleCandidate, PolicyDocument, PolicyExample,
    SchemaFormat, SecretKey, TrustedKey, TrustedPolicyConfig, ValidatedBundle,
    STANDARD_CEDAR_SCHEMA_V1,
};

pub const BENCH_NOW_MS: u64 = 1_766_500_000_000;
pub const BENCH_ONE_HOUR_MS: u64 = 3_600_000;
pub const BENCH_ISSUER: &str = "guanxi-cedar-bench";
pub const BENCH_KEY_ID: &str = "bench-key-1";

pub const MATRIX_RULE_SIZES: &[usize] = &[16, 32, 64, 128, 512, 1024];

pub const MATRIX_CEDAR_SCHEMA: &str = r#"
namespace GuanxiBench {
  entity Agent = {
    role: String,
    owner_ok: Bool,
  };
  entity Resource = {
    kind: String,
  };
  type BenchContext = {
    effective_taint: String,
    taint: Bool,
    full_access: Bool,
    trust_level: String,
    action_class: String,
    egress_zone: String,
    target_resource: String,
    owner_matches: Bool,
    expires_ok: Bool,
    trust_rank: Long,
    budget_ok: Bool,
    http_method: String,
    target_origin: String,
    rule_tag: Long,
    grant_id?: String,
    peer_id?: String,
    worktree_path?: String,
    canonical_target_path?: String,
    sensitivity_class?: String,
  };
  action "file.read" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: BenchContext,
  };
  action "domain.send" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: BenchContext,
  };
}
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyShape {
    Dense,
    EarlyAgent,
    LateTarget,
    PostOnly,
}

impl PolicyShape {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dense => "dense",
            Self::EarlyAgent => "early_agent",
            Self::LateTarget => "late_target",
            Self::PostOnly => "post_only",
        }
    }
}

pub struct PreparedProbe {
    pub class: &'static str,
    pub http_method: Option<&'static str>,
    pub expected_code: &'static str,
    pub request: Request,
}

pub struct LoadedPolicyMatrix {
    pub name: String,
    pub shape: &'static str,
    pub rule_count: usize,
    pub policy_sha256: String,
    pub policy_set: Arc<PolicySet>,
    pub entities: Arc<Entities>,
    pub probes: Vec<PreparedProbe>,
}

pub fn bench_secret() -> SecretKey {
    SecretKey::new(b"synthetic-cedar-bench-key-32byte".to_vec()).expect("valid synthetic key")
}

pub fn compute_policy_digest(schema_src: &str, docs: &[PolicyDocument]) -> String {
    let mut material = String::with_capacity(schema_src.len() + docs.len() * 128);
    material.push_str(schema_src);
    material.push('\0');
    let mut sorted: Vec<(&str, &str)> = docs
        .iter()
        .map(|d| (d.id.as_str(), d.source.as_str()))
        .collect();
    sorted.sort_by_key(|(id, _)| *id);
    for (id, src) in sorted {
        material.push_str(id);
        material.push('=');
        material.push_str(src);
        material.push('\0');
    }
    to_lower_hex(&sha256_bytes(material.as_bytes()))
}

pub fn stage_standard_16_bundle(version: &str, sequence: u64) -> Result<ValidatedBundle, String> {
    let candidate = standard_policy_bundle_candidate(
        version,
        sequence,
        BENCH_ISSUER,
        BENCH_KEY_ID,
        &bench_secret(),
        BENCH_NOW_MS - 1_000,
        BENCH_NOW_MS + 24 * BENCH_ONE_HOUR_MS,
    );
    let cfg = standard_trusted_policy_config(
        BENCH_ISSUER,
        BENCH_KEY_ID,
        bench_secret(),
        BENCH_NOW_MS,
        48 * BENCH_ONE_HOUR_MS,
    );
    stage_and_validate(&cfg, candidate).map_err(|e| format!("stage standard_16 failed: {e}"))
}

/// Loads the exact `#85` 16-rule bundle (`8 permit` / `8 forbid`) for pure `Authorizer::is_authorized`.
pub fn load_standard_16_matrix() -> Result<LoadedPolicyMatrix, String> {
    let candidate = standard_policy_bundle_candidate(
        "decision-v1",
        1,
        BENCH_ISSUER,
        BENCH_KEY_ID,
        &bench_secret(),
        BENCH_NOW_MS - 1_000,
        BENCH_NOW_MS + 24 * BENCH_ONE_HOUR_MS,
    );
    let cfg = standard_trusted_policy_config(
        BENCH_ISSUER,
        BENCH_KEY_ID,
        bench_secret(),
        BENCH_NOW_MS,
        48 * BENCH_ONE_HOUR_MS,
    );
    let validated =
        stage_and_validate(&cfg, candidate.clone()).map_err(|e| format!("stage failed: {e}"))?;
    let docs = standard_policy_documents_v1();
    let (schema, _) = Schema::from_cedarschema_str(STANDARD_CEDAR_SCHEMA_V1)
        .map_err(|e| format!("parse standard schema: {e}"))?;
    let policy_set = parse_and_validate_set(&schema, &docs)?;
    let entities = Entities::from_json_value(candidate.base_entities_json, Some(&schema))
        .map_err(|e| format!("parse standard entities: {e}"))?;

    let probes = vec![
        PreparedProbe {
            class: "file.read",
            http_method: None,
            expected_code: "Allow",
            request: build_std_request(
                &schema,
                "file.read",
                std_ctx(
                    "clean_user_intent",
                    0,
                    0,
                    2,
                    "zero_egress",
                    "read_only",
                    true,
                    false,
                    false,
                    false,
                    false,
                ),
            )?,
        },
        PreparedProbe {
            class: "worktree.edit",
            http_method: None,
            expected_code: "Allow",
            request: build_std_request(
                &schema,
                "worktree.edit",
                std_ctx(
                    "untrusted_web",
                    2,
                    2,
                    2,
                    "zero_egress",
                    "reversible_worktree",
                    true,
                    true,
                    false,
                    false,
                    false,
                ),
            )?,
        },
        PreparedProbe {
            class: "domain.send",
            http_method: Some("POST"),
            expected_code: "Allow",
            request: build_std_request(
                &schema,
                "domain.send",
                std_domain_ctx("clean_user_intent", true),
            )?,
        },
        PreparedProbe {
            class: "file.read_card_deny",
            http_method: None,
            expected_code: "ExplicitForbid",
            request: build_std_request(
                &schema,
                "file.read",
                std_ctx(
                    "clean_user_intent",
                    0,
                    0,
                    2,
                    "zero_egress",
                    "read_only",
                    true,
                    false,
                    true,
                    false,
                    false,
                ),
            )?,
        },
        PreparedProbe {
            class: "external.write_tainted",
            http_method: None,
            expected_code: "ExplicitForbid",
            request: build_std_request(
                &schema,
                "external.write",
                std_ctx(
                    "untrusted_web",
                    3,
                    3,
                    3,
                    "allowlisted_external",
                    "external_write",
                    false,
                    false,
                    false,
                    false,
                    false,
                ),
            )?,
        },
        PreparedProbe {
            class: "domain.send",
            http_method: Some("POST"),
            expected_code: "ExplicitForbid",
            request: build_std_request(
                &schema,
                "domain.send",
                std_domain_ctx("clean_user_intent", false),
            )?,
        },
        PreparedProbe {
            class: "critical.op_implicit_deny",
            http_method: None,
            expected_code: "ImplicitDeny",
            request: build_std_request(
                &schema,
                "critical.op",
                std_ctx(
                    "clean_user_intent",
                    3,
                    3,
                    4,
                    "zero_egress",
                    "critical_biometric",
                    false,
                    false,
                    false,
                    false,
                    false,
                ),
            )?,
        },
    ];

    Ok(LoadedPolicyMatrix {
        name: "standard_16".to_owned(),
        shape: "standard_8p_8f",
        rule_count: docs.len(),
        policy_sha256: validated.bundle_sha256().to_owned(),
        policy_set: Arc::new(policy_set),
        entities: Arc::new(entities),
        probes,
    })
}

pub fn generate_shape_docs(shape: PolicyShape, rule_count: usize) -> Vec<PolicyDocument> {
    assert!(rule_count >= 4, "rule_count must be >= 4");
    let mut docs = Vec::with_capacity(rule_count);
    match shape {
        PolicyShape::Dense => {
            let permit_count = rule_count / 2;
            let forbid_count = rule_count - permit_count;
            docs.push(PolicyDocument {
                id: "permit_0".to_owned(),
                source: r#"permit(principal, action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when { context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && !context.taint && context.rule_tag >= 0 };"#.to_owned(),
            });
            for i in 1..permit_count {
                docs.push(PolicyDocument {
                    id: format!("permit_{i}"),
                    source: format!(
                        r#"permit(principal, action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when {{ context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && !context.taint && context.rule_tag == {} }};"#,
                        10_000 + i
                    ),
                });
            }
            for j in 0..forbid_count {
                docs.push(PolicyDocument {
                    id: format!("forbid_{j}"),
                    source: format!(
                        r#"forbid(principal, action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when {{ context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && context.rule_tag == {} }};"#,
                        1_000 + j
                    ),
                });
            }
        }
        PolicyShape::EarlyAgent => {
            docs.push(PolicyDocument {
                id: "permit_0".to_owned(),
                source: r#"permit(principal == GuanxiBench::Agent::"bench-agent", action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when { context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && !context.taint };"#.to_owned(),
            });
            docs.push(PolicyDocument {
                id: "forbid_final".to_owned(),
                source: r#"forbid(principal == GuanxiBench::Agent::"bench-agent", action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when { context.rule_tag == 9999 };"#.to_owned(),
            });
            for j in 0..(rule_count - 2) {
                docs.push(PolicyDocument {
                    id: format!("forbid_agent_{j}"),
                    source: format!(
                        r#"forbid(principal == GuanxiBench::Agent::"other-agent-{j}", action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when {{ context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && context.target_origin == "https://other-{j}.example.invalid" }};"#
                    ),
                });
            }
        }
        PolicyShape::LateTarget => {
            docs.push(PolicyDocument {
                id: "permit_0".to_owned(),
                source: r#"permit(principal == GuanxiBench::Agent::"bench-agent", action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when { context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && !context.taint };"#.to_owned(),
            });
            docs.push(PolicyDocument {
                id: "forbid_final".to_owned(),
                source: r#"forbid(principal, action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when { context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && context.target_origin == "https://blocked-final.example.invalid" };"#.to_owned(),
            });
            for j in 0..(rule_count - 2) {
                docs.push(PolicyDocument {
                    id: format!("forbid_target_{j}"),
                    source: format!(
                        r#"forbid(principal, action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when {{ context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && context.target_origin == "https://deny-{j}.example.invalid" }};"#
                    ),
                });
            }
        }
        PolicyShape::PostOnly => {
            docs.push(PolicyDocument {
                id: "permit_0".to_owned(),
                source: r#"permit(principal == GuanxiBench::Agent::"bench-agent", action in [GuanxiBench::Action::"file.read", GuanxiBench::Action::"domain.send"], resource) when { context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && !context.taint };"#.to_owned(),
            });
            docs.push(PolicyDocument {
                id: "forbid_final".to_owned(),
                source: r#"forbid(principal, action == GuanxiBench::Action::"domain.send", resource) when { context.http_method == "POST" && context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && context.target_origin == "https://blocked-post.example.invalid" };"#.to_owned(),
            });
            for j in 0..(rule_count - 2) {
                docs.push(PolicyDocument {
                    id: format!("forbid_post_{j}"),
                    source: format!(
                        r#"forbid(principal, action == GuanxiBench::Action::"domain.send", resource) when {{ context.http_method == "POST" && context.owner_matches && context.expires_ok && context.trust_rank >= 1 && context.budget_ok && context.target_origin == "https://post-deny-{j}.example.invalid" }};"#
                    ),
                });
            }
        }
    }
    docs
}

pub fn load_shape_matrix(
    shape: PolicyShape,
    rule_count: usize,
) -> Result<LoadedPolicyMatrix, String> {
    let docs = generate_shape_docs(shape, rule_count);
    let policy_sha256 = compute_policy_digest(MATRIX_CEDAR_SCHEMA, &docs);
    let (schema, _) = Schema::from_cedarschema_str(MATRIX_CEDAR_SCHEMA)
        .map_err(|e| format!("parse matrix schema: {e}"))?;
    let policy_set = parse_and_validate_set(&schema, &docs)?;
    let entities = Entities::from_json_value(matrix_base_entities(), Some(&schema))
        .map_err(|e| format!("parse matrix entities: {e}"))?;

    let probes = match shape {
        PolicyShape::Dense => {
            let last_forbid_tag =
                i64::try_from(1_000 + (rule_count - rule_count / 2) - 1).unwrap_or(1_000);
            vec![
                PreparedProbe {
                    class: "allow",
                    http_method: None,
                    expected_code: "Allow",
                    request: build_matrix_request(
                        &schema,
                        "file.read",
                        "GET",
                        "https://safe.example.com",
                        0,
                        2,
                        false,
                    )?,
                },
                PreparedProbe {
                    class: "allow_send",
                    http_method: Some("POST"),
                    expected_code: "Allow",
                    request: build_matrix_request(
                        &schema,
                        "domain.send",
                        "POST",
                        "https://safe.example.com",
                        0,
                        2,
                        false,
                    )?,
                },
                PreparedProbe {
                    class: "deny_late_forbid",
                    http_method: None,
                    expected_code: "ExplicitForbid",
                    request: build_matrix_request(
                        &schema,
                        "file.read",
                        "GET",
                        "https://safe.example.com",
                        last_forbid_tag,
                        2,
                        false,
                    )?,
                },
                PreparedProbe {
                    class: "implicit_deny",
                    http_method: None,
                    expected_code: "ImplicitDeny",
                    request: build_matrix_request(
                        &schema,
                        "file.read",
                        "GET",
                        "https://safe.example.com",
                        0,
                        0,
                        false,
                    )?,
                },
            ]
        }
        PolicyShape::EarlyAgent => vec![
            PreparedProbe {
                class: "allow",
                http_method: None,
                expected_code: "Allow",
                request: build_matrix_request(
                    &schema,
                    "file.read",
                    "GET",
                    "https://safe.example.com",
                    0,
                    2,
                    false,
                )?,
            },
            PreparedProbe {
                class: "deny_forbid",
                http_method: None,
                expected_code: "ExplicitForbid",
                request: build_matrix_request(
                    &schema,
                    "file.read",
                    "GET",
                    "https://safe.example.com",
                    9999,
                    2,
                    false,
                )?,
            },
            PreparedProbe {
                class: "implicit_deny",
                http_method: None,
                expected_code: "ImplicitDeny",
                request: build_matrix_request(
                    &schema,
                    "file.read",
                    "GET",
                    "https://safe.example.com",
                    0,
                    0,
                    false,
                )?,
            },
        ],
        PolicyShape::LateTarget => vec![
            PreparedProbe {
                class: "allow",
                http_method: None,
                expected_code: "Allow",
                request: build_matrix_request(
                    &schema,
                    "domain.send",
                    "POST",
                    "https://safe.example.com",
                    0,
                    2,
                    false,
                )?,
            },
            PreparedProbe {
                class: "deny_late_target",
                http_method: Some("POST"),
                expected_code: "ExplicitForbid",
                request: build_matrix_request(
                    &schema,
                    "domain.send",
                    "POST",
                    "https://blocked-final.example.invalid",
                    0,
                    2,
                    false,
                )?,
            },
            PreparedProbe {
                class: "implicit_deny",
                http_method: None,
                expected_code: "ImplicitDeny",
                request: build_matrix_request(
                    &schema,
                    "file.read",
                    "GET",
                    "https://safe.example.com",
                    0,
                    0,
                    false,
                )?,
            },
        ],
        PolicyShape::PostOnly => vec![
            PreparedProbe {
                class: "non_post_read",
                http_method: Some("GET"),
                expected_code: "Allow",
                request: build_matrix_request(
                    &schema,
                    "file.read",
                    "GET",
                    "https://safe.example.com",
                    0,
                    2,
                    false,
                )?,
            },
            PreparedProbe {
                class: "non_post_read_2",
                http_method: Some("GET"),
                expected_code: "Allow",
                request: build_matrix_request(
                    &schema,
                    "file.read",
                    "GET",
                    "https://safe.example.com",
                    0,
                    2,
                    false,
                )?,
            },
            PreparedProbe {
                class: "post_allow",
                http_method: Some("POST"),
                expected_code: "Allow",
                request: build_matrix_request(
                    &schema,
                    "domain.send",
                    "POST",
                    "https://safe.example.com",
                    0,
                    2,
                    false,
                )?,
            },
            PreparedProbe {
                class: "post_deny",
                http_method: Some("POST"),
                expected_code: "ExplicitForbid",
                request: build_matrix_request(
                    &schema,
                    "domain.send",
                    "POST",
                    "https://blocked-post.example.invalid",
                    0,
                    2,
                    false,
                )?,
            },
        ],
    };

    Ok(LoadedPolicyMatrix {
        name: format!("{}_{rule_count}", shape.as_str()),
        shape: shape.as_str(),
        rule_count,
        policy_sha256,
        policy_set: Arc::new(policy_set),
        entities: Arc::new(entities),
        probes,
    })
}

/// Builds a signed `PolicyBundleCandidate` for Profile 4 (`shared_vs_per_worker`) and
/// Profile 3 generation-swap checks using `MATRIX_CEDAR_SCHEMA`.
pub fn stage_matrix_bundle(
    version: &str,
    sequence: u64,
    rule_count: usize,
    forbid_file_read: bool,
) -> Result<ValidatedBundle, String> {
    let mut docs = generate_shape_docs(PolicyShape::Dense, rule_count);
    if forbid_file_read {
        let last_idx = docs.len() - 1;
        docs[last_idx] = PolicyDocument {
            id: "forbid_swap_block".to_owned(),
            source: r#"forbid(principal, action == GuanxiBench::Action::"file.read", resource);"#
                .to_owned(),
        };
    }

    let allow_action = if forbid_file_read {
        "domain.send"
    } else {
        "file.read"
    };
    let deny_ctx = if forbid_file_read {
        matrix_ctx_json("GET", "https://safe.example.com", 0, 2, false)
    } else {
        let last_forbid_tag =
            i64::try_from(1_000 + (rule_count - rule_count / 2) - 1).unwrap_or(1_000);
        matrix_ctx_json("GET", "https://safe.example.com", last_forbid_tag, 2, false)
    };
    let deny_reason = if forbid_file_read {
        "forbid_swap_block".to_owned()
    } else {
        format!("forbid_{}", (rule_count - rule_count / 2) - 1)
    };

    let mut candidate = PolicyBundleCandidate {
        bundle_version: version.to_owned(),
        bundle_sequence: sequence,
        issuer: BENCH_ISSUER.to_owned(),
        key_id: BENCH_KEY_ID.to_owned(),
        issued_at_ms: BENCH_NOW_MS - 1_000,
        expires_at_ms: BENCH_NOW_MS + 24 * BENCH_ONE_HOUR_MS,
        schema_version: "bench-matrix-v1".to_owned(),
        schema_format: SchemaFormat::CedarSchema,
        schema_source: MATRIX_CEDAR_SCHEMA.to_owned(),
        scopes: vec!["bench".to_owned()],
        policies: docs,
        global_forbid_policy_ids: vec![],
        required_context_fields: vec!["owner_matches".to_owned(), "trust_rank".to_owned()],
        base_entities_json: matrix_base_entities(),
        examples: vec![
            PolicyExample {
                id: "ex_allow".to_owned(),
                principal_type: "GuanxiBench::Agent".to_owned(),
                principal_id: "bench-agent".to_owned(),
                action_type: "GuanxiBench::Action".to_owned(),
                action_id: allow_action.to_owned(),
                resource_type: "GuanxiBench::Resource".to_owned(),
                resource_id: "bench-res".to_owned(),
                context_json: matrix_ctx_json("GET", "https://safe.example.com", 0, 2, false),
                entities_json: None,
                expected_decision: ExpectedDecision::Allow,
                expected_reason_policy_ids: vec!["permit_0".to_owned()],
            },
            PolicyExample {
                id: "ex_deny".to_owned(),
                principal_type: "GuanxiBench::Agent".to_owned(),
                principal_id: "bench-agent".to_owned(),
                action_type: "GuanxiBench::Action".to_owned(),
                action_id: "file.read".to_owned(),
                resource_type: "GuanxiBench::Resource".to_owned(),
                resource_id: "bench-res".to_owned(),
                context_json: deny_ctx,
                entities_json: None,
                expected_decision: ExpectedDecision::Deny,
                expected_reason_policy_ids: vec![deny_reason],
            },
        ],
        declared_sha256: String::new(),
        origin_signature_hex: String::new(),
    };
    let digest = compute_bundle_sha256(&candidate);
    candidate.declared_sha256 = to_lower_hex(&digest);
    candidate.origin_signature_hex = compute_bundle_signature_hex(&bench_secret(), &digest);

    let cfg = TrustedPolicyConfig::new(
        ["bench-matrix-v1".to_owned()],
        48 * BENCH_ONE_HOUR_MS,
        BENCH_NOW_MS,
    )
    .with_trusted_key(TrustedKey {
        key_id: BENCH_KEY_ID.to_owned(),
        issuer: BENCH_ISSUER.to_owned(),
        secret: bench_secret(),
        not_before_ms: None,
        expires_at_ms: None,
    })
    .with_required_actions([
        r#"GuanxiBench::Action::"file.read""#.to_owned(),
        r#"GuanxiBench::Action::"domain.send""#.to_owned(),
    ]);
    stage_and_validate(&cfg, candidate).map_err(|e| format!("stage matrix bundle failed: {e}"))
}

pub fn matrix_base_entities() -> serde_json::Value {
    serde_json::json!([
        {
            "uid": { "type": "GuanxiBench::Agent", "id": "bench-agent" },
            "attrs": { "role": "worker", "owner_ok": true },
            "parents": []
        },
        {
            "uid": { "type": "GuanxiBench::Resource", "id": "bench-res" },
            "attrs": { "kind": "file" },
            "parents": []
        }
    ])
}

pub fn matrix_ctx_json(
    http_method: &str,
    target_origin: &str,
    rule_tag: i64,
    trust_rank: i64,
    taint: bool,
) -> serde_json::Value {
    serde_json::json!({
        "effective_taint": if taint { "untrusted_web" } else { "clean_user_intent" },
        "taint": taint,
        "full_access": false,
        "trust_level": format!("L{trust_rank}"),
        "action_class": if http_method == "POST" { "external_write" } else { "read_only" },
        "egress_zone": if http_method == "POST" { "allowlisted_external" } else { "zero_egress" },
        "target_resource": "/work/file.txt",
        "owner_matches": true,
        "expires_ok": true,
        "trust_rank": trust_rank,
        "budget_ok": true,
        "http_method": http_method,
        "target_origin": target_origin,
        "rule_tag": rule_tag,
    })
}

fn parse_and_validate_set(schema: &Schema, docs: &[PolicyDocument]) -> Result<PolicySet, String> {
    let mut set = PolicySet::new();
    for doc in docs {
        let policy = Policy::parse(Some(PolicyId::new(doc.id.as_str())), doc.source.as_str())
            .map_err(|e| format!("parse policy {}: {e}", doc.id))?;
        set.add(policy)
            .map_err(|e| format!("add policy {}: {e}", doc.id))?;
    }
    let validator = Validator::new(schema.clone());
    let validation = validator.validate(&set, ValidationMode::Strict);
    if !validation.validation_passed() {
        return Err(format!(
            "strict validation failed with {} errors",
            validation.validation_errors().count()
        ));
    }
    Ok(set)
}

fn uid(ty: &str, id: &str) -> Result<EntityUid, String> {
    let parsed_ty = EntityTypeName::from_str(ty).map_err(|e| format!("entity type {ty}: {e}"))?;
    Ok(EntityUid::from_type_name_and_id(
        parsed_ty,
        EntityId::new(id),
    ))
}

fn build_matrix_request(
    schema: &Schema,
    action_id: &str,
    http_method: &str,
    target_origin: &str,
    rule_tag: i64,
    trust_rank: i64,
    taint: bool,
) -> Result<Request, String> {
    let action = uid("GuanxiBench::Action", action_id)?;
    let ctx_val = matrix_ctx_json(http_method, target_origin, rule_tag, trust_rank, taint);
    let ctx = Context::from_json_value(ctx_val, Some((schema, &action)))
        .map_err(|e| format!("matrix context: {e}"))?;
    Request::new(
        uid("GuanxiBench::Agent", "bench-agent")?,
        action,
        uid("GuanxiBench::Resource", "bench-res")?,
        ctx,
        Some(schema),
    )
    .map_err(|e| format!("matrix request: {e}"))
}

fn build_std_request(
    schema: &Schema,
    action_id: &str,
    ctx_val: serde_json::Value,
) -> Result<Request, String> {
    let action = uid("Guanxi::Action", action_id)?;
    let ctx = Context::from_json_value(ctx_val, Some((schema, &action)))
        .map_err(|e| format!("standard context: {e}"))?;
    Request::new(
        uid("Guanxi::Agent", "example-agent")?,
        action,
        uid("Guanxi::Resource", "example-resource")?,
        ctx,
        Some(schema),
    )
    .map_err(|e| format!("standard request: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn std_ctx(
    effective_taint: &str,
    trust_rank: i64,
    action_min_trust_rank: i64,
    grant_max_trust_rank: i64,
    egress_zone: &str,
    action_class: &str,
    path_within_allowed: bool,
    path_within_worktree: bool,
    bank_card_hit: bool,
    domain_dispatch_present: bool,
    domain_verified: bool,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "effective_taint": effective_taint,
        "taint": effective_taint != "clean_user_intent",
        "full_access": false,
        "trust_level": format!("L{trust_rank}"),
        "trust_rank": trust_rank,
        "action_class": action_class,
        "action_min_trust_rank": action_min_trust_rank,
        "egress_zone": egress_zone,
        "target_resource": "/work/file.txt",
        "owner_matches": true,
        "grant_valid": true,
        "grant_max_trust_rank": grant_max_trust_rank,
        "path_within_allowed": path_within_allowed,
        "path_within_worktree": path_within_worktree,
        "has_vault_refs": false,
        "bank_card_hit": bank_card_hit,
        "sensitivity_sensitive_egress": false,
        "domain_dispatch_present": domain_dispatch_present,
        "domain_verified": domain_verified,
        "requires_secui_action": trust_rank == 4,
    });
    if path_within_allowed {
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "canonical_target_path".to_owned(),
                serde_json::Value::String("/work/file.txt".to_owned()),
            );
        }
    }
    obj
}

fn std_domain_ctx(effective_taint: &str, domain_verified: bool) -> serde_json::Value {
    let mut obj = std_ctx(
        effective_taint,
        3,
        3,
        3,
        "allowlisted_external",
        "external_write",
        false,
        false,
        false,
        true,
        domain_verified,
    );
    if let Some(map) = obj.as_object_mut() {
        map.insert(
            "target_origin".to_owned(),
            serde_json::Value::String("https://api.example.com".to_owned()),
        );
        map.insert(
            "sensitivity_class".to_owned(),
            serde_json::Value::String("secret_credential".to_owned()),
        );
    }
    obj
}
