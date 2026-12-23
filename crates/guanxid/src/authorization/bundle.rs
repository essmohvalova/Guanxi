//! Policy bundle staging, integrity/origin verification, schema compatibility, strict Cedar
//! validation, and positive/negative example execution (`#80`, `ADR-0009`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, EntityId, EntityTypeName, EntityUid, Policy,
    PolicyId, PolicySet, Request, Schema, SchemaFragment, ValidationMode, Validator,
};
use guanxi_contract::{is_clean_identifier, is_js_safe_u64};
use serde::{Deserialize, Serialize};

use super::audit::PolicyErrorClass;
use super::crypto::{
    constant_time_eq, decode_lower_hex_32, hmac_sha256, to_lower_hex, verify_hmac_sha256,
    CanonicalWriter, SecretKey,
};
use super::store::PolicyGeneration;

/// Maximum UTF-8 bytes allowed for a single policy source document.
pub const MAX_POLICY_SOURCE_BYTES: usize = 128 * 1024;
/// Maximum UTF-8 bytes allowed for a bundle schema source.
pub const MAX_SCHEMA_BYTES: usize = 256 * 1024;
/// Maximum number of policies permitted in a single bundle.
pub const MAX_POLICIES_PER_BUNDLE: usize = 1_024;
/// Maximum number of validation examples permitted in a single bundle.
pub const MAX_EXAMPLES_PER_BUNDLE: usize = 256;
/// Maximum number of entities allowed in a bundle base set or per-request entity overlay.
const MAX_ENTITIES_PER_ARRAY: usize = 1_024;
/// Maximum recursion depth when resolving nested schema common types and records.
const MAX_SCHEMA_TYPE_DEPTH: usize = 32;
/// Maximum length for bundle metadata identifiers.
const MAX_META_ID_LEN: usize = 128;

const BUNDLE_DIGEST_DOMAIN: &[u8] = b"guanxi.policy.bundle.v1\0";
const BUNDLE_SIG_DOMAIN: &[u8] = b"guanxi.policy.sig.v1\0";

/// Format of the Cedar schema inside a [`PolicyBundleCandidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFormat {
    /// Cedar JSON schema format (`Schema::from_json_str`).
    Json,
    /// Human-readable Cedar schema DSL (`Schema::from_cedarschema_str`).
    CedarSchema,
}

impl SchemaFormat {
    fn as_tag(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::CedarSchema => "cedarschema",
        }
    }
}

/// One trusted symmetric origin-authentication key entry inside [`TrustedPolicyConfig`].
///
/// NOTE: HMAC-SHA256 (`hmac 0.12` + `sha2 0.10`) provides local symmetric authenticity.
/// Asymmetric Ed25519 / Keychain-pinned roots are tracked for `#33`.
#[derive(Debug, Clone)]
pub struct TrustedKey {
    pub key_id: String,
    pub issuer: String,
    pub secret: SecretKey,
    pub not_before_ms: Option<u64>,
    pub expires_at_ms: Option<u64>,
}

/// Trusted configuration anchoring bundle integrity, origin authenticity, schema compatibility,
/// TTL bounds, and mandatory `forbid` invariants.
#[derive(Debug, Clone)]
pub struct TrustedPolicyConfig {
    pub trusted_keys: BTreeMap<String, TrustedKey>,
    pub trusted_issuers: BTreeSet<String>,
    pub compatible_schema_versions: BTreeSet<String>,
    pub required_actions: BTreeSet<String>,
    pub mandatory_forbid_ids: BTreeSet<String>,
    pub min_bundle_sequence: u64,
    pub max_bundle_ttl_ms: u64,
    pub max_clock_skew_ms: u64,
    pub reject_schema_warnings: bool,
    pub reject_validation_warnings: bool,
    pub now_ms: u64,
}

impl TrustedPolicyConfig {
    /// Creates a strict fail-closed configuration with default warning rejection enabled.
    pub fn new(
        compatible_schema_versions: impl IntoIterator<Item = String>,
        max_bundle_ttl_ms: u64,
        now_ms: u64,
    ) -> Self {
        Self {
            trusted_keys: BTreeMap::new(),
            trusted_issuers: BTreeSet::new(),
            compatible_schema_versions: compatible_schema_versions.into_iter().collect(),
            required_actions: BTreeSet::new(),
            mandatory_forbid_ids: BTreeSet::new(),
            min_bundle_sequence: 1,
            max_bundle_ttl_ms,
            max_clock_skew_ms: 0,
            reject_schema_warnings: true,
            reject_validation_warnings: true,
            now_ms,
        }
    }

    /// Registers a trusted issuer and origin verification key.
    pub fn with_trusted_key(mut self, key: TrustedKey) -> Self {
        self.trusted_issuers.insert(key.issuer.clone());
        self.trusted_keys.insert(key.key_id.clone(), key);
        self
    }

    /// Requires every validated bundle to include these `forbid` policy IDs.
    pub fn with_mandatory_forbids(mut self, ids: impl IntoIterator<Item = String>) -> Self {
        self.mandatory_forbid_ids.extend(ids);
        self
    }

    /// Requires the validated schema to permit parsing requests for these action UIDs.
    pub fn with_required_actions(mut self, actions: impl IntoIterator<Item = String>) -> Self {
        self.required_actions.extend(actions);
        self
    }

    /// Sets the reference timestamp used during staging checks.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = now_ms;
        self
    }
}

/// One Cedar policy document inside a [`PolicyBundleCandidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub id: String,
    pub source: String,
}

/// Expected authorization result for a staging validation example.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedDecision {
    Allow,
    Deny,
}

impl ExpectedDecision {
    fn as_tag(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    fn matches(self, actual: Decision) -> bool {
        matches!(
            (self, actual),
            (Self::Allow, Decision::Allow) | (Self::Deny, Decision::Deny)
        )
    }
}

/// Declarative authorization example verified against the real Cedar engine before activation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyExample {
    pub id: String,
    pub principal_type: String,
    pub principal_id: String,
    pub action_type: String,
    pub action_id: String,
    pub resource_type: String,
    pub resource_id: String,
    pub context_json: serde_json::Value,
    #[serde(default)]
    pub entities_json: Option<serde_json::Value>,
    pub expected_decision: ExpectedDecision,
    #[serde(default)]
    pub expected_reason_policy_ids: Vec<String>,
}

/// Untrusted policy bundle candidate awaiting full staging and strict validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundleCandidate {
    pub bundle_version: String,
    pub bundle_sequence: u64,
    pub issuer: String,
    pub key_id: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub schema_version: String,
    pub schema_format: SchemaFormat,
    pub schema_source: String,
    pub scopes: Vec<String>,
    pub policies: Vec<PolicyDocument>,
    pub global_forbid_policy_ids: Vec<String>,
    pub required_context_fields: Vec<String>,
    pub base_entities_json: serde_json::Value,
    pub examples: Vec<PolicyExample>,
    pub declared_sha256: String,
    pub origin_signature_hex: String,
}

/// Sanitized error returned when [`stage_and_validate`] rejects a candidate bundle.
///
/// Never echoes policy source text, entity attribute values, or secret key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleLoadError {
    InvalidConfig(&'static str),
    InvalidMetadata(&'static str),
    InvalidWindow(&'static str),
    IntegrityMismatch,
    UnknownTrustedKey,
    OriginKeyInactive,
    UntrustedIssuer,
    OriginVerificationFailed,
    IncompatibleSchemaVersion,
    SchemaParseFailed {
        warning_count: usize,
    },
    BaseEntitiesInvalid,
    EmptyPolicySet,
    TooManyPolicies,
    DuplicatePolicyId,
    PolicyParseFailed {
        policy_id: String,
    },
    MissingMandatoryForbid {
        policy_id: String,
    },
    InvalidGlobalForbid {
        policy_id: String,
    },
    StrictValidationFailed {
        error_count: usize,
        warning_count: usize,
        policy_ids: Vec<String>,
    },
    InsufficientExamples,
    TooManyExamples,
    ExampleInvalid {
        example_id: String,
    },
    ExampleEvaluationError {
        example_id: String,
        error_count: usize,
    },
    ExampleDecisionMismatch {
        example_id: String,
    },
    ExampleReasonMismatch {
        example_id: String,
    },
}

impl fmt::Display for BundleLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid trusted policy config: {msg}"),
            Self::InvalidMetadata(msg) => write!(f, "invalid bundle metadata: {msg}"),
            Self::InvalidWindow(msg) => write!(f, "invalid bundle validity window: {msg}"),
            Self::IntegrityMismatch => f.write_str("bundle SHA-256 integrity mismatch"),
            Self::UnknownTrustedKey => f.write_str("bundle origin key is not trusted"),
            Self::OriginKeyInactive => f.write_str("bundle origin key is outside validity window"),
            Self::UntrustedIssuer => f.write_str("bundle issuer is not trusted for key"),
            Self::OriginVerificationFailed => f.write_str("bundle origin signature failed"),
            Self::IncompatibleSchemaVersion => f.write_str("bundle schema version is incompatible"),
            Self::SchemaParseFailed { warning_count } => {
                write!(f, "bundle schema failed (warnings={warning_count})")
            }
            Self::BaseEntitiesInvalid => f.write_str("bundle base entities failed validation"),
            Self::EmptyPolicySet => f.write_str("bundle contains no policies"),
            Self::TooManyPolicies => f.write_str("bundle exceeds maximum policy count"),
            Self::DuplicatePolicyId => f.write_str("bundle contains duplicate policy ID"),
            Self::PolicyParseFailed { policy_id } => {
                write!(f, "policy `{policy_id}` failed to parse")
            }
            Self::MissingMandatoryForbid { policy_id } => {
                write!(
                    f,
                    "mandatory forbid policy `{policy_id}` is missing or not forbid"
                )
            }
            Self::InvalidGlobalForbid { policy_id } => {
                write!(
                    f,
                    "declared global forbid `{policy_id}` is missing or not forbid"
                )
            }
            Self::StrictValidationFailed {
                error_count,
                warning_count,
                ..
            } => write!(
                f,
                "strict Cedar validation failed (errors={error_count}, warnings={warning_count})"
            ),
            Self::InsufficientExamples => {
                f.write_str("bundle must include at least one Allow and one Deny example")
            }
            Self::TooManyExamples => f.write_str("bundle exceeds maximum example count"),
            Self::ExampleInvalid { example_id } => {
                write!(f, "bundle example `{example_id}` is invalid")
            }
            Self::ExampleEvaluationError {
                example_id,
                error_count,
            } => write!(
                f,
                "bundle example `{example_id}` raised {error_count} Cedar evaluation error(s)"
            ),
            Self::ExampleDecisionMismatch { example_id } => {
                write!(
                    f,
                    "bundle example `{example_id}` produced unexpected decision"
                )
            }
            Self::ExampleReasonMismatch { example_id } => {
                write!(
                    f,
                    "bundle example `{example_id}` matched unexpected reason policy IDs"
                )
            }
        }
    }
}

impl std::error::Error for BundleLoadError {}

/// Fully staged and validated bundle ready for atomic publication into [`super::PolicyStore`].
///
/// Can only be constructed by [`stage_and_validate`], making unvalidated publication impossible.
#[derive(Debug)]
pub struct ValidatedBundle {
    pub(crate) generation_template: Arc<PolicyGeneration>,
}

impl ValidatedBundle {
    pub fn bundle_version(&self) -> &str {
        &self.generation_template.bundle_version
    }

    pub fn bundle_sequence(&self) -> u64 {
        self.generation_template.bundle_sequence
    }

    pub fn bundle_sha256(&self) -> &str {
        &self.generation_template.bundle_sha256
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.generation_template.expires_at_ms
    }

    pub fn policy_count(&self) -> usize {
        self.generation_template.policy_ids.len()
    }
}

/// Computes the canonical SHA-256 digest covering all security-relevant bundle fields.
///
/// Policies, scopes, required context fields, global forbid IDs, and examples are sorted
/// canonically by identifier so digest checks are independent of input order.
pub fn compute_bundle_sha256(candidate: &PolicyBundleCandidate) -> [u8; 32] {
    let mut w = CanonicalWriter::new(BUNDLE_DIGEST_DOMAIN);
    w.write_str(&candidate.bundle_version);
    w.write_u64(candidate.bundle_sequence);
    w.write_str(&candidate.issuer);
    w.write_str(&candidate.key_id);
    w.write_u64(candidate.issued_at_ms);
    w.write_u64(candidate.expires_at_ms);
    w.write_str(&candidate.schema_version);
    w.write_str(candidate.schema_format.as_tag());
    w.write_str(&candidate.schema_source);

    let mut scopes = candidate.scopes.clone();
    scopes.sort();
    w.write_u64(scopes.len() as u64);
    for s in &scopes {
        w.write_str(s);
    }

    let mut policies = candidate.policies.clone();
    policies.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.source.cmp(&b.source)));
    w.write_u64(policies.len() as u64);
    for p in &policies {
        w.write_str(&p.id);
        w.write_str(&p.source);
    }

    let mut global_forbids = candidate.global_forbid_policy_ids.clone();
    global_forbids.sort();
    w.write_u64(global_forbids.len() as u64);
    for g in &global_forbids {
        w.write_str(g);
    }

    let mut req_fields = candidate.required_context_fields.clone();
    req_fields.sort();
    w.write_u64(req_fields.len() as u64);
    for f in &req_fields {
        w.write_str(f);
    }

    let entities_canon = canonicalize_json(&candidate.base_entities_json);
    w.write_str(&entities_canon);

    let mut examples = candidate.examples.clone();
    examples.sort_by(|a, b| a.id.cmp(&b.id));
    w.write_u64(examples.len() as u64);
    for ex in &examples {
        w.write_str(&ex.id);
        w.write_str(&ex.principal_type);
        w.write_str(&ex.principal_id);
        w.write_str(&ex.action_type);
        w.write_str(&ex.action_id);
        w.write_str(&ex.resource_type);
        w.write_str(&ex.resource_id);
        w.write_str(&canonicalize_json(&ex.context_json));
        match &ex.entities_json {
            Some(ent) => {
                w.write_bool(true);
                w.write_str(&canonicalize_json(ent));
            }
            None => w.write_bool(false),
        }
        w.write_str(ex.expected_decision.as_tag());
        let mut expected_reasons = ex.expected_reason_policy_ids.clone();
        expected_reasons.sort();
        w.write_u64(expected_reasons.len() as u64);
        for r in &expected_reasons {
            w.write_str(r);
        }
    }

    w.finish_sha256()
}

fn bundle_sig_message(bundle_sha256: &[u8; 32]) -> [u8; BUNDLE_SIG_DOMAIN.len() + 32] {
    let mut msg = [0u8; BUNDLE_SIG_DOMAIN.len() + 32];
    msg[..BUNDLE_SIG_DOMAIN.len()].copy_from_slice(BUNDLE_SIG_DOMAIN);
    msg[BUNDLE_SIG_DOMAIN.len()..].copy_from_slice(bundle_sha256);
    msg
}

/// Computes the lowercase hex HMAC-SHA256 origin signature for a bundle digest.
pub fn compute_bundle_signature_hex(key: &SecretKey, bundle_sha256: &[u8; 32]) -> String {
    let sig_msg = bundle_sig_message(bundle_sha256);
    to_lower_hex(&hmac_sha256(key.as_bytes(), &sig_msg))
}

/// Stages and validates an untrusted [`PolicyBundleCandidate`] against [`TrustedPolicyConfig`].
///
/// Partial acceptance and automatic dropping of broken `forbid` rules are forbidden: any single
/// integrity, origin, schema, parse, strict-validation, invariant, or example failure rejects the
/// entire candidate bundle.
pub fn stage_and_validate(
    config: &TrustedPolicyConfig,
    candidate: PolicyBundleCandidate,
) -> Result<ValidatedBundle, BundleLoadError> {
    if config.trusted_keys.is_empty() || config.trusted_issuers.is_empty() {
        return Err(BundleLoadError::InvalidConfig("empty trust roots"));
    }
    if config.compatible_schema_versions.is_empty() {
        return Err(BundleLoadError::InvalidConfig(
            "empty compatible_schema_versions",
        ));
    }
    if config.max_bundle_ttl_ms == 0 || !is_js_safe_u64(config.max_bundle_ttl_ms) {
        return Err(BundleLoadError::InvalidConfig("invalid max_bundle_ttl_ms"));
    }
    if !is_js_safe_u64(config.now_ms) || !is_js_safe_u64(config.max_clock_skew_ms) {
        return Err(BundleLoadError::InvalidConfig(
            "unsafe now_ms or max_clock_skew_ms",
        ));
    }

    // 1. Metadata & validity window checks.
    if !is_clean_identifier(&candidate.bundle_version, MAX_META_ID_LEN)
        || !is_clean_identifier(&candidate.issuer, MAX_META_ID_LEN)
        || !is_clean_identifier(&candidate.key_id, MAX_META_ID_LEN)
        || !is_clean_identifier(&candidate.schema_version, MAX_META_ID_LEN)
    {
        return Err(BundleLoadError::InvalidMetadata("malformed identifier"));
    }
    if candidate.bundle_sequence < config.min_bundle_sequence
        || candidate.bundle_sequence == 0
        || !is_js_safe_u64(candidate.bundle_sequence)
    {
        return Err(BundleLoadError::InvalidMetadata(
            "bundle_sequence below floor or unsafe",
        ));
    }
    if candidate.scopes.is_empty()
        || candidate
            .scopes
            .iter()
            .any(|s| !is_clean_identifier(s, MAX_META_ID_LEN))
    {
        return Err(BundleLoadError::InvalidMetadata("invalid or empty scopes"));
    }
    if candidate.schema_source.is_empty() || candidate.schema_source.len() > MAX_SCHEMA_BYTES {
        return Err(BundleLoadError::InvalidMetadata("invalid schema size"));
    }
    if candidate
        .required_context_fields
        .iter()
        .any(|f| !is_clean_identifier(f, MAX_META_ID_LEN))
    {
        return Err(BundleLoadError::InvalidMetadata(
            "invalid required_context_fields entry",
        ));
    }
    if !is_js_safe_u64(candidate.issued_at_ms) || !is_js_safe_u64(candidate.expires_at_ms) {
        return Err(BundleLoadError::InvalidWindow("unsafe timestamps"));
    }
    if candidate.expires_at_ms <= candidate.issued_at_ms {
        return Err(BundleLoadError::InvalidWindow("expires_at <= issued_at"));
    }
    if candidate
        .expires_at_ms
        .saturating_sub(candidate.issued_at_ms)
        > config.max_bundle_ttl_ms
    {
        return Err(BundleLoadError::InvalidWindow("ttl exceeds configured max"));
    }
    if candidate.issued_at_ms > config.now_ms.saturating_add(config.max_clock_skew_ms) {
        return Err(BundleLoadError::InvalidWindow("bundle not yet valid"));
    }
    if config.now_ms >= candidate.expires_at_ms {
        return Err(BundleLoadError::InvalidWindow("bundle already expired"));
    }

    // 2. Cryptographic integrity check (SHA-256) and origin authenticity (HMAC-SHA256).
    let declared_digest = decode_lower_hex_32(&candidate.declared_sha256)
        .ok_or(BundleLoadError::IntegrityMismatch)?;
    let computed_digest = compute_bundle_sha256(&candidate);
    if !constant_time_eq(&declared_digest, &computed_digest) {
        return Err(BundleLoadError::IntegrityMismatch);
    }

    if !config.trusted_issuers.contains(&candidate.issuer) {
        return Err(BundleLoadError::UntrustedIssuer);
    }
    let key = config
        .trusted_keys
        .get(&candidate.key_id)
        .ok_or(BundleLoadError::UnknownTrustedKey)?;
    if key.issuer != candidate.issuer {
        return Err(BundleLoadError::UntrustedIssuer);
    }
    if key.not_before_ms.is_some_and(|nb| config.now_ms < nb)
        || key.expires_at_ms.is_some_and(|exp| config.now_ms >= exp)
    {
        return Err(BundleLoadError::OriginKeyInactive);
    }
    let declared_sig = decode_lower_hex_32(&candidate.origin_signature_hex)
        .ok_or(BundleLoadError::OriginVerificationFailed)?;
    let sig_msg = bundle_sig_message(&computed_digest);
    if !verify_hmac_sha256(key.secret.as_bytes(), &sig_msg, &declared_sig) {
        return Err(BundleLoadError::OriginVerificationFailed);
    }

    // 3. Schema version compatibility and parsing via real cedar-policy.
    if !config
        .compatible_schema_versions
        .contains(&candidate.schema_version)
    {
        return Err(BundleLoadError::IncompatibleSchemaVersion);
    }
    let (schema, schema_json) = match candidate.schema_format {
        SchemaFormat::Json => {
            let parsed = Schema::from_json_str(&candidate.schema_source)
                .map_err(|_| BundleLoadError::SchemaParseFailed { warning_count: 0 })?;
            let json = serde_json::from_str::<serde_json::Value>(&candidate.schema_source)
                .map_err(|_| BundleLoadError::SchemaParseFailed { warning_count: 0 })?;
            (parsed, json)
        }
        SchemaFormat::CedarSchema => {
            let (parsed, warnings) = Schema::from_cedarschema_str(&candidate.schema_source)
                .map_err(|_| BundleLoadError::SchemaParseFailed { warning_count: 0 })?;
            let warning_count = warnings.into_iter().count();
            if config.reject_schema_warnings && warning_count > 0 {
                return Err(BundleLoadError::SchemaParseFailed { warning_count });
            }
            let (fragment, _) = SchemaFragment::from_cedarschema_str(&candidate.schema_source)
                .map_err(|_| BundleLoadError::SchemaParseFailed { warning_count: 0 })?;
            let json = fragment
                .to_json_value()
                .map_err(|_| BundleLoadError::SchemaParseFailed { warning_count: 0 })?;
            (parsed, json)
        }
    };
    let context_schemas = extract_context_schemas(&schema_json);

    // 4. Parse schema action entities once to verify required actions and record known action IDs.
    let action_entities = schema
        .action_entities()
        .map_err(|_| BundleLoadError::SchemaParseFailed { warning_count: 0 })?;
    if !config.required_actions.is_empty() {
        for raw_action in &config.required_actions {
            let Ok(action_uid) = EntityUid::from_str(raw_action) else {
                return Err(BundleLoadError::SchemaParseFailed { warning_count: 0 });
            };
            if action_entities.get(&action_uid).is_none() {
                return Err(BundleLoadError::IncompatibleSchemaVersion);
            }
        }
    }
    let known_action_ids: BTreeSet<String> = action_entities
        .iter()
        .map(|entity| {
            let uid = entity.uid();
            let id_str: &str = uid.id().as_ref();
            id_str.to_owned()
        })
        .collect();

    // 5. Parse and validate base entities against the schema.
    if !candidate.base_entities_json.is_array() {
        return Err(BundleLoadError::BaseEntitiesInvalid);
    }
    let base_entity_uids_for_examples = collect_entity_uid_keys(&candidate.base_entities_json)
        .ok_or(BundleLoadError::BaseEntitiesInvalid)?;
    let base_entities =
        Entities::from_json_value(candidate.base_entities_json.clone(), Some(&schema))
            .map_err(|_| BundleLoadError::BaseEntitiesInvalid)?;

    // 6. Parse EVERY policy atomically — never skip or drop an erroneous forbid rule.
    if candidate.policies.is_empty() {
        return Err(BundleLoadError::EmptyPolicySet);
    }
    if candidate.policies.len() > MAX_POLICIES_PER_BUNDLE {
        return Err(BundleLoadError::TooManyPolicies);
    }
    let mut policy_set = PolicySet::new();
    let mut policy_ids = BTreeSet::new();
    let mut policy_effects = BTreeMap::new();
    for doc in &candidate.policies {
        if !is_clean_identifier(&doc.id, MAX_META_ID_LEN)
            || doc.source.is_empty()
            || doc.source.len() > MAX_POLICY_SOURCE_BYTES
        {
            return Err(BundleLoadError::PolicyParseFailed {
                policy_id: "invalid_id".to_owned(),
            });
        }
        if !policy_ids.insert(doc.id.clone()) {
            return Err(BundleLoadError::DuplicatePolicyId);
        }
        let policy_id = PolicyId::new(doc.id.as_str());
        let policy = Policy::parse(Some(policy_id), doc.source.as_str()).map_err(|_| {
            BundleLoadError::PolicyParseFailed {
                policy_id: doc.id.clone(),
            }
        })?;
        policy_effects.insert(doc.id.clone(), policy.effect());
        policy_set
            .add(policy)
            .map_err(|_| BundleLoadError::DuplicatePolicyId)?;
    }

    for mandatory_id in &config.mandatory_forbid_ids {
        if policy_effects.get(mandatory_id) != Some(&Effect::Forbid) {
            return Err(BundleLoadError::MissingMandatoryForbid {
                policy_id: mandatory_id.clone(),
            });
        }
    }

    let mut global_forbid_policy_ids = BTreeSet::new();
    for gf_id in &candidate.global_forbid_policy_ids {
        if policy_effects.get(gf_id) != Some(&Effect::Forbid) {
            return Err(BundleLoadError::InvalidGlobalForbid {
                policy_id: gf_id.clone(),
            });
        }
        global_forbid_policy_ids.insert(gf_id.clone());
    }

    // 7. Strict Cedar static validation against the parsed schema.
    let validator = Validator::new(schema.clone());
    let validation = validator.validate(&policy_set, ValidationMode::Strict);
    let error_count = validation.validation_errors().count();
    let warning_count = validation.validation_warnings().count();
    if !validation.validation_passed() || (config.reject_validation_warnings && warning_count > 0) {
        let mut failing_ids = BTreeSet::new();
        for err in validation.validation_errors() {
            let pid = err.policy_id().to_string();
            if policy_ids.contains(&pid) {
                failing_ids.insert(pid);
            }
        }
        return Err(BundleLoadError::StrictValidationFailed {
            error_count,
            warning_count,
            policy_ids: failing_ids.into_iter().collect(),
        });
    }

    // 8. Positive and negative examples executed on the real Cedar Authorizer.
    if candidate.examples.len() > MAX_EXAMPLES_PER_BUNDLE {
        return Err(BundleLoadError::TooManyExamples);
    }
    let mut saw_allow = false;
    let mut saw_deny = false;
    let mut seen_example_ids = BTreeSet::new();
    let authorizer = Authorizer::new();

    for ex in &candidate.examples {
        if !is_clean_identifier(&ex.id, MAX_META_ID_LEN) || !seen_example_ids.insert(ex.id.clone())
        {
            return Err(BundleLoadError::ExampleInvalid {
                example_id: "invalid_example".to_owned(),
            });
        }
        let principal =
            build_entity_uid(&ex.principal_type, &ex.principal_id).ok_or_else(|| {
                BundleLoadError::ExampleInvalid {
                    example_id: ex.id.clone(),
                }
            })?;
        let action = build_entity_uid(&ex.action_type, &ex.action_id).ok_or_else(|| {
            BundleLoadError::ExampleInvalid {
                example_id: ex.id.clone(),
            }
        })?;
        let resource = build_entity_uid(&ex.resource_type, &ex.resource_id).ok_or_else(|| {
            BundleLoadError::ExampleInvalid {
                example_id: ex.id.clone(),
            }
        })?;

        if !candidate.required_context_fields.is_empty() {
            let Some(ctx_obj) = ex.context_json.as_object() else {
                return Err(BundleLoadError::ExampleInvalid {
                    example_id: ex.id.clone(),
                });
            };
            if candidate
                .required_context_fields
                .iter()
                .any(|field| !matches!(ctx_obj.get(field), Some(v) if !v.is_null()))
            {
                return Err(BundleLoadError::ExampleInvalid {
                    example_id: ex.id.clone(),
                });
            }
        }

        let ctx = Context::from_json_value(ex.context_json.clone(), Some((&schema, &action)))
            .map_err(|_| BundleLoadError::ExampleInvalid {
                example_id: ex.id.clone(),
            })?;
        let request =
            Request::new(principal, action, resource, ctx, Some(&schema)).map_err(|_| {
                BundleLoadError::ExampleInvalid {
                    example_id: ex.id.clone(),
                }
            })?;

        let entities = match &ex.entities_json {
            Some(extra) => merge_entity_json_arrays(
                &candidate.base_entities_json,
                &base_entity_uids_for_examples,
                extra,
            )
            .and_then(|merged| Entities::from_json_value(merged, Some(&schema)).ok())
            .ok_or_else(|| BundleLoadError::ExampleInvalid {
                example_id: ex.id.clone(),
            })?,
            None => base_entities.clone(),
        };

        let response = authorizer.is_authorized(&request, &policy_set, &entities);
        let err_count = response.diagnostics().errors().count();
        if err_count > 0 {
            return Err(BundleLoadError::ExampleEvaluationError {
                example_id: ex.id.clone(),
                error_count: err_count,
            });
        }
        if !ex.expected_decision.matches(response.decision()) {
            return Err(BundleLoadError::ExampleDecisionMismatch {
                example_id: ex.id.clone(),
            });
        }
        if !ex.expected_reason_policy_ids.is_empty() {
            let expected: BTreeSet<String> =
                ex.expected_reason_policy_ids.iter().cloned().collect();
            let actual: BTreeSet<String> = response
                .diagnostics()
                .reason()
                .map(ToString::to_string)
                .collect();
            if expected != actual {
                return Err(BundleLoadError::ExampleReasonMismatch {
                    example_id: ex.id.clone(),
                });
            }
        }
        match ex.expected_decision {
            ExpectedDecision::Allow => saw_allow = true,
            ExpectedDecision::Deny => saw_deny = true,
        }
    }

    if !saw_allow || !saw_deny {
        return Err(BundleLoadError::InsufficientExamples);
    }

    let scopes: BTreeSet<String> = candidate.scopes.into_iter().collect();
    let required_context_fields: BTreeSet<String> =
        candidate.required_context_fields.into_iter().collect();

    Ok(ValidatedBundle {
        generation_template: Arc::new(PolicyGeneration {
            generation: 0,
            bundle_version: candidate.bundle_version,
            bundle_sequence: candidate.bundle_sequence,
            bundle_sha256: to_lower_hex(&computed_digest),
            issuer: candidate.issuer,
            key_id: candidate.key_id,
            issued_at_ms: candidate.issued_at_ms,
            expires_at_ms: candidate.expires_at_ms,
            max_clock_skew_ms: config.max_clock_skew_ms,
            schema_version: candidate.schema_version,
            scopes,
            policy_ids,
            global_forbid_policy_ids,
            required_context_fields,
            known_action_ids,
            schema,
            policy_set,
            base_entities,
            base_entities_json: candidate.base_entities_json,
            base_entity_uids: base_entity_uids_for_examples,
            context_schemas,
        }),
    })
}

/// Builds a typed Cedar [`EntityUid`] from validated type and ID strings.
pub(crate) fn build_entity_uid(type_name: &str, entity_id: &str) -> Option<EntityUid> {
    if !is_clean_identifier(type_name, MAX_META_ID_LEN)
        || !is_clean_identifier(entity_id, MAX_META_ID_LEN)
    {
        return None;
    }
    let parsed_type = EntityTypeName::from_str(type_name).ok()?;
    let parsed_id = EntityId::new(entity_id);
    Some(EntityUid::from_type_name_and_id(parsed_type, parsed_id))
}

/// Schema-derived attribute expectation used to classify context deserialization failures
/// without brittle diagnostic string matching.
#[derive(Debug, Clone)]
pub(crate) struct ContextRecordSchema {
    attributes: BTreeMap<String, ContextAttrSpec>,
}

#[derive(Debug, Clone)]
struct ContextAttrSpec {
    required: bool,
    ty: ContextAttrType,
}

#[derive(Debug, Clone)]
enum ContextAttrType {
    String,
    Long,
    Bool,
    Entity,
    Extension,
    Set(Box<ContextAttrType>),
    Record(ContextRecordSchema),
    Unknown,
}

/// Classifies a failed `Context::from_json_value` call using the compiled action context schema.
pub(crate) fn classify_context_json_error(
    context_schemas: &BTreeMap<(String, String), ContextRecordSchema>,
    action_type: &str,
    action_id: &str,
    ctx_json: &serde_json::Value,
) -> PolicyErrorClass {
    let ns = action_namespace(action_type);
    let Some(record) = context_schemas.get(&(ns.to_owned(), action_id.to_owned())) else {
        return PolicyErrorClass::InvalidRequest;
    };
    let Some(obj) = ctx_json.as_object() else {
        return PolicyErrorClass::TypeError;
    };
    let mut has_missing = false;
    let mut has_type_error = false;
    inspect_record_against_schema(record, obj, 0, &mut has_missing, &mut has_type_error);
    if has_missing {
        PolicyErrorClass::MissingRequiredFact
    } else if has_type_error {
        PolicyErrorClass::TypeError
    } else {
        PolicyErrorClass::InvalidRequest
    }
}

fn action_namespace(action_type: &str) -> &str {
    if action_type == "Action" {
        ""
    } else {
        action_type.strip_suffix("::Action").unwrap_or("")
    }
}

fn inspect_record_against_schema(
    record: &ContextRecordSchema,
    obj: &serde_json::Map<String, serde_json::Value>,
    depth: usize,
    has_missing: &mut bool,
    has_type_error: &mut bool,
) {
    if depth >= MAX_SCHEMA_TYPE_DEPTH {
        return;
    }
    for (name, spec) in &record.attributes {
        match obj.get(name) {
            None => {
                if spec.required {
                    *has_missing = true;
                }
            }
            Some(val) => {
                inspect_value_against_type(&spec.ty, val, depth + 1, has_missing, has_type_error);
            }
        }
    }
}

fn inspect_value_against_type(
    ty: &ContextAttrType,
    val: &serde_json::Value,
    depth: usize,
    has_missing: &mut bool,
    has_type_error: &mut bool,
) {
    if depth >= MAX_SCHEMA_TYPE_DEPTH {
        return;
    }
    match ty {
        ContextAttrType::String => {
            if !val.is_string() {
                *has_type_error = true;
            }
        }
        ContextAttrType::Long => {
            if !val.is_i64() {
                *has_type_error = true;
            }
        }
        ContextAttrType::Bool => {
            if !val.is_boolean() {
                *has_type_error = true;
            }
        }
        ContextAttrType::Entity => {
            if !val.is_object() {
                *has_type_error = true;
            }
        }
        ContextAttrType::Extension => {
            if !val.is_string() && !val.is_object() {
                *has_type_error = true;
            }
        }
        ContextAttrType::Set(elem_ty) => {
            let Some(items) = val.as_array() else {
                *has_type_error = true;
                return;
            };
            for item in items {
                inspect_value_against_type(elem_ty, item, depth + 1, has_missing, has_type_error);
            }
        }
        ContextAttrType::Record(sub_record) => {
            let Some(sub_obj) = val.as_object() else {
                *has_type_error = true;
                return;
            };
            inspect_record_against_schema(
                sub_record,
                sub_obj,
                depth + 1,
                has_missing,
                has_type_error,
            );
        }
        ContextAttrType::Unknown => {}
    }
}

fn extract_context_schemas(
    schema_json: &serde_json::Value,
) -> BTreeMap<(String, String), ContextRecordSchema> {
    let mut out = BTreeMap::new();
    let Some(namespaces) = schema_json.as_object() else {
        return out;
    };
    let mut common_types: BTreeMap<(String, String), &serde_json::Value> = BTreeMap::new();
    for (ns, ns_val) in namespaces {
        if let Some(ct_map) = ns_val
            .get("commonTypes")
            .and_then(serde_json::Value::as_object)
        {
            for (type_name, type_def) in ct_map {
                common_types.insert((ns.clone(), type_name.clone()), type_def);
            }
        }
    }
    for (ns, ns_val) in namespaces {
        let Some(actions) = ns_val.get("actions").and_then(serde_json::Value::as_object) else {
            continue;
        };
        for (action_id, action_def) in actions {
            let context_def = action_def.get("appliesTo").and_then(|v| v.get("context"));
            let record = match context_def {
                Some(def) => match parse_schema_type(def, ns, &common_types, 0) {
                    ContextAttrType::Record(rec) => rec,
                    _ => ContextRecordSchema {
                        attributes: BTreeMap::new(),
                    },
                },
                None => ContextRecordSchema {
                    attributes: BTreeMap::new(),
                },
            };
            out.insert((ns.clone(), action_id.clone()), record);
        }
    }
    out
}

fn lookup_common_type<'a>(
    name: &str,
    current_ns: &str,
    common_types: &BTreeMap<(String, String), &'a serde_json::Value>,
) -> Option<(&'a serde_json::Value, String)> {
    if let Some((ns, local)) = name.rsplit_once("::") {
        return common_types
            .get(&(ns.to_owned(), local.to_owned()))
            .map(|v| (*v, ns.to_owned()));
    }
    if let Some(v) = common_types.get(&(current_ns.to_owned(), name.to_owned())) {
        return Some((*v, current_ns.to_owned()));
    }
    common_types
        .get(&(String::new(), name.to_owned()))
        .map(|v| (*v, String::new()))
}

fn parse_schema_type(
    def: &serde_json::Value,
    current_ns: &str,
    common_types: &BTreeMap<(String, String), &serde_json::Value>,
    depth: usize,
) -> ContextAttrType {
    if depth >= MAX_SCHEMA_TYPE_DEPTH {
        return ContextAttrType::Unknown;
    }
    let Some(obj) = def.as_object() else {
        return ContextAttrType::Unknown;
    };
    let Some(ty) = obj.get("type").and_then(serde_json::Value::as_str) else {
        return ContextAttrType::Unknown;
    };
    match ty {
        "Record" => {
            let mut attributes = BTreeMap::new();
            if let Some(attrs) = obj.get("attributes").and_then(serde_json::Value::as_object) {
                for (attr_name, attr_def) in attrs {
                    let required = attr_def
                        .get("required")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true);
                    let attr_ty = parse_schema_type(attr_def, current_ns, common_types, depth + 1);
                    attributes.insert(
                        attr_name.clone(),
                        ContextAttrSpec {
                            required,
                            ty: attr_ty,
                        },
                    );
                }
            }
            ContextAttrType::Record(ContextRecordSchema { attributes })
        }
        "Set" => {
            let elem = obj
                .get("element")
                .map(|e| parse_schema_type(e, current_ns, common_types, depth + 1))
                .unwrap_or(ContextAttrType::Unknown);
            ContextAttrType::Set(Box::new(elem))
        }
        "Entity" => ContextAttrType::Entity,
        "Extension" => ContextAttrType::Extension,
        "EntityOrCommon" => {
            let Some(name) = obj.get("name").and_then(serde_json::Value::as_str) else {
                return ContextAttrType::Unknown;
            };
            resolve_named_schema_type(name, current_ns, common_types, depth + 1, true)
        }
        other => resolve_named_schema_type(other, current_ns, common_types, depth + 1, false),
    }
}

fn resolve_named_schema_type(
    name: &str,
    current_ns: &str,
    common_types: &BTreeMap<(String, String), &serde_json::Value>,
    depth: usize,
    fallback_entity: bool,
) -> ContextAttrType {
    let stripped = name.strip_prefix("__cedar::").unwrap_or(name);
    match stripped {
        "String" => ContextAttrType::String,
        "Long" => ContextAttrType::Long,
        "Boolean" | "Bool" => ContextAttrType::Bool,
        "ipaddr" | "decimal" | "datetime" | "duration" => ContextAttrType::Extension,
        _ => {
            if let Some((target_def, target_ns)) =
                lookup_common_type(name, current_ns, common_types)
            {
                parse_schema_type(target_def, &target_ns, common_types, depth + 1)
            } else if fallback_entity {
                ContextAttrType::Entity
            } else {
                ContextAttrType::Unknown
            }
        }
    }
}

/// Merges two Cedar JSON entity arrays while rejecting any duplicate `(type, id)` UID so request
/// entities can never shadow or override trusted base entities.
pub(crate) fn merge_entity_json_arrays(
    base: &serde_json::Value,
    base_uids: &BTreeSet<(String, String)>,
    extra: &serde_json::Value,
) -> Option<serde_json::Value> {
    let base_arr = base.as_array()?;
    let extra_arr = extra.as_array()?;
    if extra_arr.len() > MAX_ENTITIES_PER_ARRAY
        || base_arr.len().saturating_add(extra_arr.len()) > MAX_ENTITIES_PER_ARRAY
    {
        return None;
    }
    let mut seen_extra = BTreeSet::new();
    let mut merged = Vec::with_capacity(base_arr.len() + extra_arr.len());
    merged.extend(base_arr.iter().cloned());
    for item in extra_arr {
        let key = entity_uid_key(item)?;
        if base_uids.contains(&key) || !seen_extra.insert(key) {
            return None;
        }
        merged.push(item.clone());
    }
    Some(serde_json::Value::Array(merged))
}

pub(crate) fn collect_entity_uid_keys(
    val: &serde_json::Value,
) -> Option<BTreeSet<(String, String)>> {
    let arr = val.as_array()?;
    if arr.len() > MAX_ENTITIES_PER_ARRAY {
        return None;
    }
    let mut keys = BTreeSet::new();
    for item in arr {
        let key = entity_uid_key(item)?;
        if !keys.insert(key) {
            return None;
        }
    }
    Some(keys)
}

pub(crate) fn entity_uid_key(item: &serde_json::Value) -> Option<(String, String)> {
    let uid = item.get("uid")?.as_object()?;
    let ty = uid.get("type")?.as_str()?.to_owned();
    let id = uid.get("id")?.as_str()?.to_owned();
    Some((ty, id))
}

/// Deterministic canonical JSON serializer with sorted object keys for digest calculation.
pub(crate) fn canonicalize_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<(&str, &serde_json::Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            sorted.sort_by_key(|(k, _)| *k);
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(encoded_key) = serde_json::to_string(k) {
                    out.push_str(&encoded_key);
                }
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
        serde_json::Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        other => {
            if let Ok(encoded) = serde_json::to_string(other) {
                out.push_str(&encoded);
            }
        }
    }
}
