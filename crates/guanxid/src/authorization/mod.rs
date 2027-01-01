//! Tier-0 AWS Cedar policy staging, immutable generation store, monotonic revocation state,
//! fail-closed authorizer wrapper, and sanitized audit sink (`#80`, `ADR-0002`, `ADR-0009`).
//!
//! # Security Invariants
//! - Only bundles verified by [`stage_and_validate`] (integrity SHA-256, origin HMAC-SHA256,
//!   schema compatibility, strict Cedar validation, mandatory `forbid` rules, and positive/negative
//!   real Cedar examples) can produce a [`ValidatedBundle`] for [`PolicyStore::publish`].
//! - Any diagnostic error reported by `cedar_policy::Authorizer::is_authorized` — including
//!   `Decision::Allow` with 1+ error — maps to [`PolicyOutcomeCode::EvaluationFault`] with
//!   `allow_execution == false`.
//! - `RevocationState` is strictly monotonic and never rolls back when re-activating a retained
//!   previous policy generation.
//! - Zero LLM calls exist anywhere in this module (`ADR-0002`).

pub mod audit;
pub mod authorizer;
pub mod bundle;
pub mod crypto;
pub mod decision;
pub mod domain;
pub mod policy_bundle_v1;
pub mod providers;
#[cfg(test)]
mod reaction;
pub mod store;
pub mod target_guard;

pub use audit::{
    format_client_message, AuditSink, FaultRecordInput, InMemoryAuditSink, PolicyAuditEvent,
    PolicyErrorClass, PolicyOutcomeCode, DEFAULT_MAX_AUDIT_GROUPS,
};
pub use authorizer::{
    classify_cedar_response, AuthorizationMode, AuthorizationOutcome, CedarAuthorizer,
    ClassifiedCedarResponse, EffectState, PolicyEvalRequest, RawDecisionKind,
};
pub use bundle::{
    compute_bundle_sha256, compute_bundle_signature_hex, stage_and_validate, BundleLoadError,
    ExpectedDecision, PolicyBundleCandidate, PolicyDocument, PolicyExample, SchemaFormat,
    TrustedKey, TrustedPolicyConfig, ValidatedBundle, MAX_EXAMPLES_PER_BUNDLE,
    MAX_POLICIES_PER_BUNDLE, MAX_POLICY_SOURCE_BYTES, MAX_SCHEMA_BYTES,
};
pub use crypto::{
    constant_time_eq, hmac_sha256, sha256_bytes, to_lower_hex, verify_hmac_sha256, SecretKey,
};
pub use decision::{DecisionEvaluation, DecisionPolicyEvaluator, DecisionTiming};
pub use domain::{is_canonical_rfc3986_path, verify_domain_dispatch, DomainDenyCode};
pub use policy_bundle_v1::{
    standard_policy_bundle_candidate, standard_policy_documents_v1, standard_trusted_policy_config,
    STANDARD_CEDAR_SCHEMA_V1, STANDARD_MANDATORY_FORBIDS_V1, STANDARD_REQUIRED_CONTEXT_FIELDS_V1,
    STANDARD_SCHEMA_VERSION_V1, STANDARD_SCOPES_V1,
};
pub use providers::{
    compute_input_binding_sha256, compute_secui_binding_sha256, egress_rank,
    min_trust_for_action_class, strictest_egress, strictest_taint, taint_rank, ActionFactsProvider,
    DomainBindingRecord, DomainDispatchFacts, DomainTrustProvider, FileAccessIntent, GrantProvider,
    GrantRecord, IdentityProvider, OwnerContext, PolicyClock, SecUiApprovalProvider,
    SecUiApprovalRecord, SecUiBindingParams, SystemPolicyClock, TrustedActionFacts,
};
pub use store::{
    FileRevocationPersistence, InMemoryRevocationPersistence, PersistenceError, PolicyGeneration,
    PolicySnapshot, PolicyStore, RevocationPersistence, RevocationState, RevocationTarget,
    SnapshotError, StoreError,
};
pub use target_guard::{TargetError, VerifiedTarget};
