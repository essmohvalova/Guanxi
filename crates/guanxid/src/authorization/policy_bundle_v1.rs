//! Canonical 16-rule Tier-0 AWS Cedar policy bundle (8 `permit` + 8 `forbid`) and schema
//! shared by `#85` single-action evaluation and `#93` latency benchmarks (`ADR-0009`, `ADR-0010`).

use super::bundle::{
    compute_bundle_sha256, compute_bundle_signature_hex, ExpectedDecision, PolicyBundleCandidate,
    PolicyDocument, PolicyExample, SchemaFormat, TrustedKey, TrustedPolicyConfig,
};
use super::crypto::{to_lower_hex, SecretKey};

/// Schema version tag anchored by the 16-rule `#85` policy bundle.
pub const STANDARD_SCHEMA_VERSION_V1: &str = "guanxi-decision-v1";

/// All bundle scopes declared by [`standard_policy_bundle_candidate`].
pub const STANDARD_SCOPES_V1: &[&str] = &["files", "browser", "egress", "critical"];

/// Mandatory `forbid` policy IDs enforced during staging.
pub const STANDARD_MANDATORY_FORBIDS_V1: &[&str] = &[
    "forbid_bank_card_deny",
    "forbid_identity_or_owner_mismatch",
    "forbid_trust_below_floor_or_grant",
    "forbid_path_outside_scope",
    "forbid_tainted_high_trust_or_egress",
    "forbid_tainted_sensitive_class",
    "forbid_unverified_domain_egress",
    "forbid_tainted_outside_worktree",
];

/// Required context attributes checked prior to Cedar evaluation (blocks N-1 missing-fact gaps).
pub const STANDARD_REQUIRED_CONTEXT_FIELDS_V1: &[&str] = &[
    "effective_taint",
    "taint",
    "trust_rank",
    "action_min_trust_rank",
    "owner_matches",
    "grant_valid",
    "grant_max_trust_rank",
    "path_within_allowed",
    "path_within_worktree",
    "has_vault_refs",
    "bank_card_hit",
    "sensitivity_sensitive_egress",
    "domain_dispatch_present",
    "domain_verified",
    "requires_secui_action",
];

/// Cedar schema defining `Agent`, `Resource`, shared `ActionContext`, and all 7 Tier-0 actions.
pub const STANDARD_CEDAR_SCHEMA_V1: &str = r#"
namespace Guanxi {
  entity Agent = {
    owner_user_id: String,
    profile_id: String,
    has_project: Bool,
    project_id: String,
    is_owner_local: Bool,
  };
  entity Resource = {
    resource_kind: String,
  };
  type ActionContext = {
    effective_taint: String,
    taint: Bool,
    full_access: Bool,
    trust_level: String,
    trust_rank: Long,
    action_class: String,
    action_min_trust_rank: Long,
    egress_zone: String,
    target_resource: String,
    owner_matches: Bool,
    grant_valid: Bool,
    grant_max_trust_rank: Long,
    path_within_allowed: Bool,
    path_within_worktree: Bool,
    has_vault_refs: Bool,
    bank_card_hit: Bool,
    sensitivity_sensitive_egress: Bool,
    domain_dispatch_present: Bool,
    domain_verified: Bool,
    requires_secui_action: Bool,
    grant_id?: String,
    peer_id?: String,
    worktree_path?: String,
    canonical_target_path?: String,
    target_origin?: String,
    sensitivity_class?: String,
  };
  action "file.read" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "draft.write" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "worktree.edit" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "browser.input" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "external.write" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "domain.send" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
  action "critical.op" appliesTo {
    principal: [Agent],
    resource: [Resource],
    context: ActionContext,
  };
}
"#;

/// Returns the 16 Cedar policies (`8 permit` + `8 forbid`) implementing `#85` invariants.
pub fn standard_policy_documents_v1() -> Vec<PolicyDocument> {
    vec![
        // ---- 8 permit rules ----
        PolicyDocument {
            id: "permit_readonly_clean".to_owned(),
            source: r#"permit(principal, action == Guanxi::Action::"file.read", resource) when { context.effective_taint == "clean_user_intent" && context.trust_rank >= 0 && (context.egress_zone == "zero_egress" || context.egress_zone == "local_only") && context.path_within_allowed };"#.to_owned(),
        },
        PolicyDocument {
            id: "permit_readonly_tainted_zero_egress".to_owned(),
            source: r#"permit(principal, action == Guanxi::Action::"file.read", resource) when { context.effective_taint != "clean_user_intent" && context.trust_rank <= 1 && context.egress_zone == "zero_egress" && context.path_within_allowed };"#.to_owned(),
        },
        PolicyDocument {
            id: "permit_draft_local_clean".to_owned(),
            source: r#"permit(principal, action == Guanxi::Action::"draft.write", resource) when { context.effective_taint == "clean_user_intent" && context.trust_rank >= 1 && (context.egress_zone == "zero_egress" || context.egress_zone == "local_only") && context.path_within_worktree };"#.to_owned(),
        },
        PolicyDocument {
            id: "permit_draft_local_tainted_zero_egress".to_owned(),
            source: r#"permit(principal, action == Guanxi::Action::"draft.write", resource) when { context.effective_taint != "clean_user_intent" && context.trust_rank <= 1 && context.egress_zone == "zero_egress" && context.path_within_worktree };"#.to_owned(),
        },
        PolicyDocument {
            id: "permit_worktree_l2_reversible".to_owned(),
            source: r#"permit(principal, action == Guanxi::Action::"worktree.edit", resource) when { context.path_within_worktree && ((context.effective_taint == "clean_user_intent" && context.trust_rank >= 2 && (context.egress_zone == "zero_egress" || context.egress_zone == "local_only")) || (context.effective_taint != "clean_user_intent" && context.trust_rank == 2 && context.egress_zone == "zero_egress")) };"#.to_owned(),
        },
        PolicyDocument {
            id: "permit_browser_input_clean".to_owned(),
            source: r#"permit(principal, action == Guanxi::Action::"browser.input", resource) when { context.effective_taint == "clean_user_intent" && context.trust_rank >= 2 && !context.bank_card_hit && context.egress_zone == "zero_egress" && !(context has sensitivity_class) && !context.has_vault_refs && !(context has target_origin) && !context.domain_dispatch_present && principal.is_owner_local };"#.to_owned(),
        },
        PolicyDocument {
            id: "permit_external_write_or_domain_send".to_owned(),
            source: r#"permit(principal, action in [Guanxi::Action::"external.write", Guanxi::Action::"domain.send"], resource) when { context.effective_taint == "clean_user_intent" && context.trust_rank >= 3 && ((action == Guanxi::Action::"external.write" && !context.domain_dispatch_present && !(context has sensitivity_class) && !context.has_vault_refs && !(context has target_origin) && (context.egress_zone == "allowlisted_external" || context.egress_zone == "public_web") && principal.is_owner_local) || (action == Guanxi::Action::"domain.send" && context.domain_dispatch_present && context.domain_verified && context.egress_zone == "allowlisted_external" && principal.is_owner_local)) };"#.to_owned(),
        },
        PolicyDocument {
            id: "permit_critical_biometric_clean".to_owned(),
            source: r#"permit(principal, action == Guanxi::Action::"critical.op", resource) when { context.effective_taint == "clean_user_intent" && context.trust_rank == 4 && context.egress_zone == "zero_egress" && !(context has sensitivity_class) && !context.has_vault_refs && !(context has target_origin) && !context.domain_dispatch_present && principal.is_owner_local };"#.to_owned(),
        },
        // ---- 8 forbid rules ----
        PolicyDocument {
            id: "forbid_bank_card_deny".to_owned(),
            source: r#"forbid(principal, action, resource) when { context.bank_card_hit };"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_identity_or_owner_mismatch".to_owned(),
            source: r#"forbid(principal, action, resource) when { !context.owner_matches || !context.grant_valid };"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_trust_below_floor_or_grant".to_owned(),
            source: r#"forbid(principal, action, resource) when { context.trust_rank < context.action_min_trust_rank || context.trust_rank > context.grant_max_trust_rank };"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_path_outside_scope".to_owned(),
            source: r#"forbid(principal, action, resource) when { ((action == Guanxi::Action::"file.read" || action == Guanxi::Action::"draft.write" || action == Guanxi::Action::"worktree.edit") && !context.path_within_allowed) || (context has canonical_target_path && !(context.canonical_target_path like "/*")) };"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_tainted_high_trust_or_egress".to_owned(),
            source: r#"forbid(principal, action, resource) when { context.effective_taint != "clean_user_intent" && (context.trust_rank >= 3 || context.egress_zone != "zero_egress" || action == Guanxi::Action::"browser.input" || action == Guanxi::Action::"external.write" || action == Guanxi::Action::"domain.send" || action == Guanxi::Action::"critical.op" || context.has_vault_refs) };"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_tainted_sensitive_class".to_owned(),
            source: r#"forbid(principal, action, resource) when { context.effective_taint != "clean_user_intent" && context.sensitivity_sensitive_egress };"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_unverified_domain_egress".to_owned(),
            source: r#"forbid(principal, action, resource) when { (action == Guanxi::Action::"domain.send" && (!context.domain_dispatch_present || !context.domain_verified || context.effective_taint != "clean_user_intent" || context.egress_zone != "allowlisted_external" || !principal.is_owner_local)) || (action != Guanxi::Action::"domain.send" && (context has sensitivity_class || context.has_vault_refs || context has target_origin || context.domain_dispatch_present || context.egress_zone == "secret_vault")) || ((action == Guanxi::Action::"external.write" || action == Guanxi::Action::"browser.input" || action == Guanxi::Action::"critical.op") && !principal.is_owner_local) || (action == Guanxi::Action::"external.write" && context.egress_zone != "allowlisted_external" && context.egress_zone != "public_web") || ((action == Guanxi::Action::"browser.input" || action == Guanxi::Action::"critical.op") && context.egress_zone != "zero_egress") };"#.to_owned(),
        },
        PolicyDocument {
            id: "forbid_tainted_outside_worktree".to_owned(),
            source: r#"forbid(principal, action in [Guanxi::Action::"draft.write", Guanxi::Action::"worktree.edit"], resource) when { context.effective_taint != "clean_user_intent" && !context.path_within_worktree };"#.to_owned(),
        },
    ]
}

/// Builds the matching [`TrustedPolicyConfig`] for staging [`standard_policy_bundle_candidate`].
pub fn standard_trusted_policy_config(
    issuer: &str,
    key_id: &str,
    secret: SecretKey,
    now_ms: u64,
    max_bundle_ttl_ms: u64,
) -> TrustedPolicyConfig {
    TrustedPolicyConfig::new(
        [STANDARD_SCHEMA_VERSION_V1.to_owned()],
        max_bundle_ttl_ms,
        now_ms,
    )
    .with_trusted_key(TrustedKey {
        key_id: key_id.to_owned(),
        issuer: issuer.to_owned(),
        secret,
        not_before_ms: None,
        expires_at_ms: None,
    })
    .with_mandatory_forbids(
        STANDARD_MANDATORY_FORBIDS_V1
            .iter()
            .map(|s| (*s).to_owned()),
    )
    .with_required_actions([
        r#"Guanxi::Action::"file.read""#.to_owned(),
        r#"Guanxi::Action::"draft.write""#.to_owned(),
        r#"Guanxi::Action::"worktree.edit""#.to_owned(),
        r#"Guanxi::Action::"browser.input""#.to_owned(),
        r#"Guanxi::Action::"external.write""#.to_owned(),
        r#"Guanxi::Action::"domain.send""#.to_owned(),
        r#"Guanxi::Action::"critical.op""#.to_owned(),
    ])
}

/// Builds and signs the canonical 16-rule [`PolicyBundleCandidate`] (`8 permit` / `8 forbid`)
/// with positive and negative examples exercising real Cedar evaluation.
#[allow(clippy::too_many_arguments)]
pub fn standard_policy_bundle_candidate(
    bundle_version: &str,
    bundle_sequence: u64,
    issuer: &str,
    key_id: &str,
    signing_key: &SecretKey,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> PolicyBundleCandidate {
    let base_entities_json = serde_json::json!([
        {
            "uid": { "type": "Guanxi::Agent", "id": "example-agent" },
            "attrs": {
                "owner_user_id": "example-owner",
                "profile_id": "example-profile",
                "has_project": false,
                "project_id": "",
                "is_owner_local": true,
            },
            "parents": []
        },
        {
            "uid": { "type": "Guanxi::Resource", "id": "example-resource" },
            "attrs": {
                "resource_kind": "file",
            },
            "parents": []
        }
    ]);

    let examples = vec![
        make_example(
            "allow_readonly_clean",
            "file.read",
            base_example_ctx(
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
                false,
            ),
            ExpectedDecision::Allow,
            &["permit_readonly_clean"],
        ),
        make_example(
            "allow_tainted_l2_worktree",
            "worktree.edit",
            base_example_ctx(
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
                false,
            ),
            ExpectedDecision::Allow,
            &["permit_worktree_l2_reversible"],
        ),
        make_example(
            "allow_domain_send_clean",
            "domain.send",
            domain_example_ctx("clean_user_intent", true),
            ExpectedDecision::Allow,
            &["permit_external_write_or_domain_send"],
        ),
        make_example(
            "deny_bank_card_clean",
            "file.read",
            base_example_ctx(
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
                false,
            ),
            ExpectedDecision::Deny,
            &["forbid_bank_card_deny"],
        ),
        make_example(
            "deny_tainted_external_write",
            "external.write",
            base_example_ctx(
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
                false,
            ),
            ExpectedDecision::Deny,
            &["forbid_tainted_high_trust_or_egress"],
        ),
        make_example(
            "deny_unverified_domain_send",
            "domain.send",
            domain_example_ctx("clean_user_intent", false),
            ExpectedDecision::Deny,
            &["forbid_unverified_domain_egress"],
        ),
        make_example(
            "deny_tainted_worktree_escape",
            "worktree.edit",
            base_example_ctx(
                "untrusted_web",
                2,
                2,
                2,
                "zero_egress",
                "reversible_worktree",
                true,
                false,
                false,
                false,
                false,
                false,
            ),
            ExpectedDecision::Deny,
            &["forbid_tainted_outside_worktree"],
        ),
        make_example(
            "deny_trust_below_floor",
            "external.write",
            base_example_ctx(
                "clean_user_intent",
                1,
                3,
                3,
                "allowlisted_external",
                "external_write",
                false,
                false,
                false,
                false,
                false,
                false,
            ),
            ExpectedDecision::Deny,
            &["forbid_trust_below_floor_or_grant"],
        ),
    ];

    let mut candidate = PolicyBundleCandidate {
        bundle_version: bundle_version.to_owned(),
        bundle_sequence,
        issuer: issuer.to_owned(),
        key_id: key_id.to_owned(),
        issued_at_ms,
        expires_at_ms,
        schema_version: STANDARD_SCHEMA_VERSION_V1.to_owned(),
        schema_format: SchemaFormat::CedarSchema,
        schema_source: STANDARD_CEDAR_SCHEMA_V1.to_owned(),
        scopes: STANDARD_SCOPES_V1.iter().map(|s| (*s).to_owned()).collect(),
        policies: standard_policy_documents_v1(),
        global_forbid_policy_ids: STANDARD_MANDATORY_FORBIDS_V1
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        required_context_fields: STANDARD_REQUIRED_CONTEXT_FIELDS_V1
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        base_entities_json,
        examples,
        declared_sha256: String::new(),
        origin_signature_hex: String::new(),
    };
    let digest = compute_bundle_sha256(&candidate);
    candidate.declared_sha256 = to_lower_hex(&digest);
    candidate.origin_signature_hex = compute_bundle_signature_hex(signing_key, &digest);
    candidate
}

fn make_example(
    id: &str,
    action_id: &str,
    context_json: serde_json::Value,
    expected_decision: ExpectedDecision,
    expected_reasons: &[&str],
) -> PolicyExample {
    PolicyExample {
        id: id.to_owned(),
        principal_type: "Guanxi::Agent".to_owned(),
        principal_id: "example-agent".to_owned(),
        action_type: "Guanxi::Action".to_owned(),
        action_id: action_id.to_owned(),
        resource_type: "Guanxi::Resource".to_owned(),
        resource_id: "example-resource".to_owned(),
        context_json,
        entities_json: None,
        expected_decision,
        expected_reason_policy_ids: expected_reasons.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[allow(clippy::too_many_arguments)]
fn base_example_ctx(
    effective_taint: &str,
    trust_rank: i64,
    action_min_trust_rank: i64,
    grant_max_trust_rank: i64,
    egress_zone: &str,
    action_class: &str,
    path_within_allowed: bool,
    path_within_worktree: bool,
    bank_card_hit: bool,
    sensitivity_sensitive_egress: bool,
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
        "sensitivity_sensitive_egress": sensitivity_sensitive_egress,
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

fn domain_example_ctx(effective_taint: &str, domain_verified: bool) -> serde_json::Value {
    let mut obj = base_example_ctx(
        effective_taint,
        3,
        3,
        3,
        "allowlisted_external",
        "external_write",
        false,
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
