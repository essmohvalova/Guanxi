//! Stage-2 integration of grant mutations and revocations with `#102` transaction primitives
//! (`atomic::begin_command`, `write_command_receipt`, `plan_outbox_event`, `write_outbox_event`,
//! `plan_command_usage`, `commit_command_usage`).
//!
//! Guarantees:
//! - State (`guanxi_grants` / `guanxi_grant_revocations`), sanitized domain audit
//!   (`guanxi_grant_audit`), shared idempotency receipt (`atomic_receipts`), outbox event
//!   (`atomic_outbox`), and logical usage accounting (`_guanxi_atomic_meta`) commit or roll back
//!   together inside the caller's `&mut StorageTx<'_>`.
//! - Canonical receipt payloads and outbox events contain only opaque identifiers, stable codes,
//!   integers, and domain-separated SHA-256 digests — zero raw paths, secrets, or actor names.
//! - Replaying an existing `operation_key` never skips security checks: parameter/schema mismatches
//!   fail with `IdempotencyConflict`, and matching mint replays re-verify active `#85` policy,
//!   `PolicyStore` revocations, full DB chain, expiry, `issued_at_ms`, root pins, parent binding,
//!   and persisted audit before returning the original receipt. A receipt never restores revoked
//!   or expired authority.
//! - Revocation does not require an active `#85` policy snapshot, so stale policy cannot block
//!   revoking a grant. Replaying a revocation receipt verifies that the persisted revocation and
//!   matching audit event remain intact.
//!
//! External / missing dependencies not implemented here:
//! - `#105`: aggregate `BudgetEnvelope` reservation, settlement, and unknown-outcome hold.
//! - `#106`: final pre-effect revocation/policy recheck and post-dispatch late ACK settlement.
//! - `#102`/`#109`: internal control-path revocations in `storage::finalgate`,
//!   `storage::dispatch::integration`, and `local_profile::protected_dispatch` route through
//!   [`revoke_grant_with_context`] → [`revoke_grant_atomic`]. Public/RPC `grant.*` routing in
//!   `AtomicProfile` / `operation.get_receipt` remains separate (callers must not serve grant
//!   receipts without full replay checks).

use std::fmt;

use guanxi_contract::policy::{ActionClass, BudgetEnvelope, EgressZone, TrustLevel};
use guanxi_contract::rpc::OperationKey as ContractOperationKey;
use guanxi_contract::{is_clean_identifier, MAX_SAFE_JS_INT};

use crate::authorization::crypto::CanonicalWriter;
use crate::authorization::{taint_rank, to_lower_hex, CedarAuthorizer};
use crate::storage::atomic::{
    begin_command, commit_command_usage, plan_command_usage, plan_outbox_event,
    plan_revocation_usage, write_command_receipt, write_outbox_event, CommandMeta, CommandRequest,
    CommandStart, TrustedContext,
};
use crate::storage::{OperationKey, StorageError, StorageTx};

use super::{
    binding_actor_digest, binding_recipient_digest, corrupt, deny,
    ensure_not_revoked_in_policy_store, field_digest, load_grant_audit_event, load_grant_optional,
    load_revocation, mint_child_grant, mint_root_grant, none_digest, recheck_policy_before_mint,
    require_active_policy, require_current_profile, resolve_root_pins, revoke_grant,
    validate_audit_event, validate_authority, validate_binding, validate_child_request_shape,
    validate_now, validate_policy, validate_reason_code, validate_root_request, verify_chain,
    ChildGrantRequest, GrantAuditEvent, GrantConstraints, GrantRevocation, PolicyBinding,
    RevocationKind, RevokeGrantRequest, RootGrantRequest, StoredGrant, TrustedActorBinding,
    TrustedAuthority, MAX_GRANT_ID_LEN,
};

/// `#102` command method name for trusted root grant issuance.
pub const GRANT_METHOD_MINT_ROOT: &str = "grant.mint_root";
/// `#102` command method name for attenuated subgrant issuance.
pub const GRANT_METHOD_MINT_SUBGRANT: &str = "grant.mint_subgrant";
/// `#102` command method name for grant revocation or cancellation.
pub const GRANT_METHOD_REVOKE: &str = "grant.revoke";

const OUTBOX_TOPIC_MINT_ROOT: &str = "grant.minted";
const OUTBOX_TOPIC_MINT_SUBGRANT: &str = "grant.subgrant.minted";
const OUTBOX_TOPIC_REVOKED: &str = "grant.revoked";

/// Trusted `#102` command envelope for a grant mutation or revocation.
#[derive(Clone)]
pub struct GrantCommandContext<'a> {
    pub trusted: &'a TrustedContext,
    pub operation_key: &'a OperationKey,
    pub params_schema_version: u32,
}

impl fmt::Debug for GrantCommandContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantCommandContext")
            .field("trusted", self.trusted)
            .field("operation_key", &"<redacted>")
            .field("params_schema_version", &self.params_schema_version)
            .finish()
    }
}

/// Result of a `#102`-integrated grant mutation or revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantCommandReceipt<T> {
    pub value: T,
    pub replayed: bool,
}

#[derive(serde::Serialize)]
struct CanonicalGrantPayload<'a> {
    v: u32,
    method: &'a str,
    grant_id: &'a str,
    request_sha256: &'a str,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMintReceipt {
    seq: u64,
    event_kind: String,
    decision: String,
    reason_code: String,
    grant_id: String,
    grant_version: u64,
    parent_grant_id: Option<String>,
    parent_version: Option<u64>,
    actor_digest: String,
    recipient_digest: String,
    action_digest: String,
    policy_generation: u64,
    policy_bundle_sha256: String,
    occurred_at_ms: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRevokeReceipt {
    grant_id: String,
    version: u64,
    kind: String,
    revoked_at_ms: u64,
    reason_code: String,
    already_revoked: bool,
    audit_seq: Option<u64>,
    policy_generation: u64,
    policy_bundle_sha256: String,
}

#[derive(serde::Serialize)]
struct MintOutboxPayload<'a> {
    event_kind: &'a str,
    grant_id: &'a str,
    grant_version: u64,
    parent_grant_id: Option<&'a str>,
    parent_version: Option<u64>,
    audit_seq: u64,
    policy_generation: u64,
    policy_bundle_sha256: &'a str,
    occurred_at_ms: u64,
}

#[derive(serde::Serialize)]
struct RevokeOutboxPayload<'a> {
    event_kind: &'a str,
    grant_id: &'a str,
    grant_version: u64,
    reason_code: &'a str,
    audit_seq: u64,
    policy_generation: u64,
    policy_bundle_sha256: &'a str,
    revoked_at_ms: u64,
}

struct ExpectedMint<'a> {
    event_kind: &'a str,
    reason_code: &'a str,
    grant_id: &'a str,
    parent: Option<(&'a str, u64)>,
    binding: &'a TrustedActorBinding,
    actor_digest: String,
    recipient_digest: String,
    max_trust: TrustLevel,
    allowed_paths: &'a [String],
    budget: BudgetEnvelope,
    expires_at_ms: Option<u64>,
    constraints: &'a GrantConstraints,
    policy: &'a PolicyBinding,
}

/// Atomically issues a trusted root grant together with `#102` receipt, outbox event, and usage
/// accounting, or performs full replay verification when `cmd.operation_key` already committed.
pub fn mint_root_grant_atomic(
    tx: &mut StorageTx<'_>,
    cmd: &GrantCommandContext<'_>,
    authorizer: &CedarAuthorizer,
    authority: &TrustedAuthority,
    request: &RootGrantRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<GrantCommandReceipt<GrantAuditEvent>, StorageError> {
    validate_command_context(cmd, authority.profile_id())?;
    if request.binding.profile_id != authority.profile_id() {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }
    if request.binding.owner_user_id != cmd.trusted.owner_id() {
        return Err(deny("GRANT_ACTOR_BINDING_MISMATCH"));
    }
    let request_sha256 = root_request_sha256(cmd.trusted, request, policy);
    let canonical_payload =
        build_canonical_payload(GRANT_METHOD_MINT_ROOT, &request.grant_id, &request_sha256)?;
    let cmd_req = command_request(cmd, GRANT_METHOD_MINT_ROOT, &canonical_payload);

    match begin_command(tx, &cmd_req)? {
        CommandStart::Replay(stored) => {
            let expected = ExpectedMint {
                event_kind: "mint_root",
                reason_code: "ROOT_GRANT_ISSUED",
                grant_id: &request.grant_id,
                parent: None,
                binding: &request.binding,
                actor_digest: binding_actor_digest(&request.binding),
                recipient_digest: binding_recipient_digest(&request.binding),
                max_trust: request.max_trust,
                allowed_paths: &request.allowed_paths,
                budget: request.budget,
                expires_at_ms: request.expires_at_ms,
                constraints: &request.constraints,
                policy,
            };
            let event = replay_mint_root(
                tx,
                authorizer,
                authority,
                request,
                &expected,
                &stored.result_json,
                now_ms,
            )?;
            Ok(GrantCommandReceipt {
                value: event,
                replayed: true,
            })
        }
        CommandStart::Fresh(meta) => {
            let event = mint_root_grant(tx, authorizer, authority, request, policy, now_ms)?;
            persist_mint_records(
                tx,
                &cmd_req,
                &meta,
                OUTBOX_TOPIC_MINT_ROOT,
                &event,
                &request.grant_id,
            )?;
            let post = require_active_policy(authorizer, policy, now_ms)?;
            ensure_not_revoked_in_policy_store(&post, [request.grant_id.as_str()])?;
            Ok(GrantCommandReceipt {
                value: event,
                replayed: false,
            })
        }
    }
}

/// Atomically issues an attenuated child grant together with `#102` receipt, outbox event, and
/// usage accounting, or performs full ancestor-chain replay verification when `cmd.operation_key`
/// already committed.
pub fn mint_child_grant_atomic(
    tx: &mut StorageTx<'_>,
    cmd: &GrantCommandContext<'_>,
    authorizer: &CedarAuthorizer,
    caller: &TrustedActorBinding,
    request: &ChildGrantRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<GrantCommandReceipt<GrantAuditEvent>, StorageError> {
    validate_command_context(cmd, &caller.profile_id)?;
    if request.recipient.profile_id != caller.profile_id {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }
    if caller.owner_user_id != cmd.trusted.owner_id()
        || request.recipient.owner_user_id != cmd.trusted.owner_id()
    {
        return Err(deny("GRANT_ACTOR_BINDING_MISMATCH"));
    }
    let request_sha256 = child_request_sha256(cmd.trusted, caller, request, policy);
    let canonical_payload = build_canonical_payload(
        GRANT_METHOD_MINT_SUBGRANT,
        &request.requested_grant_id,
        &request_sha256,
    )?;
    let cmd_req = command_request(cmd, GRANT_METHOD_MINT_SUBGRANT, &canonical_payload);

    match begin_command(tx, &cmd_req)? {
        CommandStart::Replay(stored) => {
            let expected = ExpectedMint {
                event_kind: "mint_subgrant",
                reason_code: "SUBGRANT_ISSUED",
                grant_id: &request.requested_grant_id,
                parent: Some((&request.parent_grant_id, request.parent_version)),
                binding: &request.recipient,
                actor_digest: binding_actor_digest(caller),
                recipient_digest: binding_recipient_digest(&request.recipient),
                max_trust: request.max_trust,
                allowed_paths: &request.allowed_paths,
                budget: request.budget,
                expires_at_ms: request.expires_at_ms,
                constraints: &request.constraints,
                policy,
            };
            let event = replay_mint_child(
                tx,
                authorizer,
                caller,
                request,
                &expected,
                &stored.result_json,
                now_ms,
            )?;
            Ok(GrantCommandReceipt {
                value: event,
                replayed: true,
            })
        }
        CommandStart::Fresh(meta) => {
            let event = mint_child_grant(tx, authorizer, caller, request, policy, now_ms)?;
            persist_mint_records(
                tx,
                &cmd_req,
                &meta,
                OUTBOX_TOPIC_MINT_SUBGRANT,
                &event,
                &request.requested_grant_id,
            )?;
            let Some(child) =
                load_grant_optional(tx, &caller.profile_id, &request.requested_grant_id, 1)?
            else {
                return Err(corrupt());
            };
            let chain = verify_chain(tx, &caller.profile_id, &child, policy, now_ms)?;
            let post = require_active_policy(authorizer, policy, now_ms)?;
            ensure_not_revoked_in_policy_store(&post, chain.grant_ids.iter().map(String::as_str))?;
            Ok(GrantCommandReceipt {
                value: event,
                replayed: false,
            })
        }
    }
}

/// Atomically revokes or cancels an exact grant version together with `#102` receipt, outbox
/// event (for a newly recorded revocation), and usage accounting. Never requires an active `#85`
/// policy snapshot, and replay verifies the revocation remains persisted.
pub fn revoke_grant_atomic(
    tx: &mut StorageTx<'_>,
    cmd: &GrantCommandContext<'_>,
    authority: &TrustedAuthority,
    request: &RevokeGrantRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<GrantCommandReceipt<GrantRevocation>, StorageError> {
    validate_command_context(cmd, authority.profile_id())?;
    let request_sha256 = revoke_request_sha256(cmd.trusted, request, policy);
    let canonical_payload =
        build_canonical_payload(GRANT_METHOD_REVOKE, &request.grant_id, &request_sha256)?;
    let cmd_req = command_request(cmd, GRANT_METHOD_REVOKE, &canonical_payload);

    match begin_command(tx, &cmd_req)? {
        CommandStart::Replay(stored) => {
            let revocation = replay_revoke(
                tx,
                cmd.trusted,
                authority,
                request,
                policy,
                &stored.result_json,
                now_ms,
            )?;
            Ok(GrantCommandReceipt {
                value: revocation,
                replayed: true,
            })
        }
        CommandStart::Fresh(meta) => {
            validate_authority(authority)?;
            validate_policy(policy)?;
            validate_now(now_ms)?;
            validate_revoke_request_shape(request)?;
            require_current_profile(tx, authority.profile_id())?;
            super::ensure_grant_schema(tx)?;
            let Some(grant) = load_grant_optional(
                tx,
                authority.profile_id(),
                &request.grant_id,
                request.expected_version,
            )?
            else {
                return Err(deny("GRANT_NOT_FOUND_OR_STALE_VERSION"));
            };
            if grant.binding.owner_user_id != cmd.trusted.owner_id() {
                return Err(deny("GRANT_ACTOR_BINDING_MISMATCH"));
            }
            let revocation = revoke_grant(tx, authority, request, policy, now_ms)?;
            persist_revoke_records(tx, &cmd_req, &meta, &revocation, policy)?;
            Ok(GrantCommandReceipt {
                value: revocation,
                replayed: false,
            })
        }
    }
}

/// Executes an atomic grant revocation inside a caller-owned transaction using a trusted service
/// context and a caller-supplied stable operation key.
///
/// Pins `params_schema_version` to `1` for internal control paths and rejects profile mismatches
/// before touching durable state or receipts.
pub(crate) fn revoke_grant_with_context(
    tx: &mut StorageTx<'_>,
    trusted: &TrustedContext,
    operation_key: &OperationKey,
    authority: &TrustedAuthority,
    request: &RevokeGrantRequest,
    policy: &PolicyBinding,
    now_ms: u64,
) -> Result<GrantCommandReceipt<GrantRevocation>, StorageError> {
    if trusted.profile_id().as_str() != authority.profile_id() {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }
    let cmd = GrantCommandContext {
        trusted,
        operation_key,
        params_schema_version: 1,
    };
    revoke_grant_atomic(tx, &cmd, authority, request, policy, now_ms)
}

fn replay_mint_root(
    tx: &mut StorageTx<'_>,
    authorizer: &CedarAuthorizer,
    authority: &TrustedAuthority,
    request: &RootGrantRequest,
    expected: &ExpectedMint<'_>,
    result_json: &str,
    now_ms: u64,
) -> Result<GrantAuditEvent, StorageError> {
    validate_authority(authority)?;
    validate_policy(expected.policy)?;
    validate_now(now_ms)?;
    validate_root_request(request, authority, now_ms)?;
    require_current_profile(tx, authority.profile_id())?;
    super::ensure_grant_schema(tx)?;
    let snapshot = require_active_policy(authorizer, expected.policy, now_ms)?;
    let event = verify_mint_receipt_and_audit(tx, authority, expected, result_json)?;
    let Some(stored) = load_grant_optional(tx, authority.profile_id(), &request.grant_id, 1)?
    else {
        return Err(corrupt());
    };
    verify_stored_matches_mint(&stored, expected, event.occurred_at_ms)?;
    let chain = verify_chain(tx, authority.profile_id(), &stored, expected.policy, now_ms)?;
    let checked_ids: Vec<&str> = chain.grant_ids.iter().map(String::as_str).collect();
    ensure_not_revoked_in_policy_store(&snapshot, checked_ids.iter().copied())?;
    verify_pins_match_request(request.allowed_paths.as_slice(), &stored)?;
    recheck_policy_before_mint(authorizer, expected.policy, &snapshot, &checked_ids, now_ms)?;
    Ok(event)
}

fn replay_mint_child(
    tx: &mut StorageTx<'_>,
    authorizer: &CedarAuthorizer,
    caller: &TrustedActorBinding,
    request: &ChildGrantRequest,
    expected: &ExpectedMint<'_>,
    result_json: &str,
    now_ms: u64,
) -> Result<GrantAuditEvent, StorageError> {
    validate_binding(caller)?;
    validate_policy(expected.policy)?;
    validate_now(now_ms)?;
    validate_child_request_shape(request, caller, now_ms)?;
    let authority = TrustedAuthority::bind(&caller.profile_id)?;
    require_current_profile(tx, &caller.profile_id)?;
    super::ensure_grant_schema(tx)?;
    let snapshot = require_active_policy(authorizer, expected.policy, now_ms)?;
    let event = verify_mint_receipt_and_audit(tx, &authority, expected, result_json)?;
    let Some(parent) = load_grant_optional(
        tx,
        &caller.profile_id,
        &request.parent_grant_id,
        request.parent_version,
    )?
    else {
        return Err(corrupt());
    };
    if &parent.binding != caller {
        return Err(deny("GRANT_CALLER_NOT_BOUND_TO_PARENT"));
    }
    if !parent.constraints.can_delegate {
        return Err(deny("GRANT_DELEGATION_NOT_ALLOWED"));
    }
    let Some(stored) = load_grant_optional(tx, &caller.profile_id, &request.requested_grant_id, 1)?
    else {
        return Err(corrupt());
    };
    verify_stored_matches_mint(&stored, expected, event.occurred_at_ms)?;
    let chain = verify_chain(tx, &caller.profile_id, &stored, expected.policy, now_ms)?;
    let checked_ids: Vec<&str> = chain.grant_ids.iter().map(String::as_str).collect();
    ensure_not_revoked_in_policy_store(&snapshot, checked_ids.iter().copied())?;
    verify_pins_match_request(request.allowed_paths.as_slice(), &stored)?;
    recheck_policy_before_mint(authorizer, expected.policy, &snapshot, &checked_ids, now_ms)?;
    Ok(event)
}

fn replay_revoke(
    tx: &mut StorageTx<'_>,
    trusted: &TrustedContext,
    authority: &TrustedAuthority,
    request: &RevokeGrantRequest,
    policy: &PolicyBinding,
    result_json: &str,
    now_ms: u64,
) -> Result<GrantRevocation, StorageError> {
    validate_authority(authority)?;
    validate_policy(policy)?;
    validate_now(now_ms)?;
    validate_revoke_request_shape(request)?;
    require_current_profile(tx, authority.profile_id())?;
    super::ensure_grant_schema(tx)?;
    let Some(grant) = load_grant_optional(
        tx,
        authority.profile_id(),
        &request.grant_id,
        request.expected_version,
    )?
    else {
        return Err(corrupt());
    };
    if grant.binding.owner_user_id != trusted.owner_id() {
        return Err(deny("GRANT_ACTOR_BINDING_MISMATCH"));
    }
    let rec: StoredRevokeReceipt = serde_json::from_str(result_json).map_err(|_| corrupt())?;
    let kind = RevocationKind::parse(&rec.kind).ok_or_else(corrupt)?;
    if rec.grant_id != request.grant_id
        || rec.version != request.expected_version
        || rec.policy_generation != policy.generation
        || rec.policy_bundle_sha256 != policy.bundle_sha256
    {
        return Err(corrupt());
    }
    validate_reason_code(&rec.reason_code)?;
    let Some(existing) = load_revocation(
        tx,
        authority.profile_id(),
        &request.grant_id,
        request.expected_version,
    )?
    else {
        return Err(corrupt());
    };
    if existing.kind != kind
        || existing.revoked_at_ms != rec.revoked_at_ms
        || existing.reason_code != rec.reason_code
    {
        return Err(corrupt());
    }
    match (rec.already_revoked, rec.audit_seq) {
        (false, Some(seq)) => {
            let audit = load_grant_audit_event(tx, authority, seq)?;
            if audit.event_kind != kind.audit_event_kind()
                || audit.decision != "recorded"
                || audit.reason_code != rec.reason_code
                || audit.grant_id != rec.grant_id
                || audit.grant_version != rec.version
                || audit.parent_grant_id.as_deref()
                    != grant.parent.as_ref().map(|(id, _)| id.as_str())
                || audit.parent_version != grant.parent.as_ref().map(|(_, ver)| *ver)
                || audit.actor_digest
                    != field_digest("guanxi.grant.revoker.v1", &[authority.profile_id()])
                || audit.recipient_digest != binding_recipient_digest(&grant.binding)
                || audit.action_digest != none_digest()
                || audit.policy_generation != policy.generation
                || audit.policy_bundle_sha256 != policy.bundle_sha256
                || audit.occurred_at_ms != rec.revoked_at_ms
            {
                return Err(corrupt());
            }
        }
        (true, None) => {}
        _ => return Err(corrupt()),
    }
    Ok(GrantRevocation {
        grant_id: rec.grant_id,
        version: rec.version,
        kind,
        revoked_at_ms: rec.revoked_at_ms,
        reason_code: rec.reason_code,
        already_revoked: true,
        audit_seq: rec.audit_seq,
    })
}

fn persist_mint_records(
    tx: &mut StorageTx<'_>,
    cmd_req: &CommandRequest<'_>,
    meta: &CommandMeta,
    topic: &str,
    event: &GrantAuditEvent,
    grant_id: &str,
) -> Result<(), StorageError> {
    let stored_receipt = StoredMintReceipt {
        seq: event.seq,
        event_kind: event.event_kind.clone(),
        decision: event.decision.clone(),
        reason_code: event.reason_code.clone(),
        grant_id: event.grant_id.clone(),
        grant_version: event.grant_version,
        parent_grant_id: event.parent_grant_id.clone(),
        parent_version: event.parent_version,
        actor_digest: event.actor_digest.clone(),
        recipient_digest: event.recipient_digest.clone(),
        action_digest: event.action_digest.clone(),
        policy_generation: event.policy_generation,
        policy_bundle_sha256: event.policy_bundle_sha256.clone(),
        occurred_at_ms: event.occurred_at_ms,
    };
    let result_json =
        serde_json::to_string(&stored_receipt).map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let outbox_payload = MintOutboxPayload {
        event_kind: &event.event_kind,
        grant_id: &event.grant_id,
        grant_version: event.grant_version,
        parent_grant_id: event.parent_grant_id.as_deref(),
        parent_version: event.parent_version,
        audit_seq: event.seq,
        policy_generation: event.policy_generation,
        policy_bundle_sha256: &event.policy_bundle_sha256,
        occurred_at_ms: event.occurred_at_ms,
    };
    let outbox_json =
        serde_json::to_string(&outbox_payload).map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    let event_plan = plan_outbox_event(meta, topic, &outbox_json)?;
    let cost = command_cost(
        cmd_req.canonical_payload.len(),
        result_json.len(),
        event_plan.payload_json.len(),
        grant_id.len(),
    )?;
    let usage = plan_command_usage(meta, cost)?;
    write_command_receipt(tx, cmd_req, &result_json, Some(&event_plan.event_id))?;
    write_outbox_event(tx, cmd_req.ctx, &event_plan)?;
    commit_command_usage(tx, meta, &usage, Some(&event_plan))
}

fn persist_revoke_records(
    tx: &mut StorageTx<'_>,
    cmd_req: &CommandRequest<'_>,
    meta: &CommandMeta,
    revocation: &GrantRevocation,
    policy: &PolicyBinding,
) -> Result<(), StorageError> {
    let stored_receipt = StoredRevokeReceipt {
        grant_id: revocation.grant_id.clone(),
        version: revocation.version,
        kind: revocation.kind.as_str().to_owned(),
        revoked_at_ms: revocation.revoked_at_ms,
        reason_code: revocation.reason_code.clone(),
        already_revoked: revocation.already_revoked,
        audit_seq: revocation.audit_seq,
        policy_generation: policy.generation,
        policy_bundle_sha256: policy.bundle_sha256.clone(),
    };
    let result_json =
        serde_json::to_string(&stored_receipt).map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
    if !revocation.already_revoked {
        let audit_seq = revocation.audit_seq.ok_or_else(corrupt)?;
        let outbox_payload = RevokeOutboxPayload {
            event_kind: revocation.kind.audit_event_kind(),
            grant_id: &revocation.grant_id,
            grant_version: revocation.version,
            reason_code: &revocation.reason_code,
            audit_seq,
            policy_generation: policy.generation,
            policy_bundle_sha256: &policy.bundle_sha256,
            revoked_at_ms: revocation.revoked_at_ms,
        };
        let outbox_json = serde_json::to_string(&outbox_payload)
            .map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))?;
        let event_plan = plan_outbox_event(meta, OUTBOX_TOPIC_REVOKED, &outbox_json)?;
        let cost = command_cost(
            cmd_req.canonical_payload.len(),
            result_json.len(),
            event_plan.payload_json.len(),
            revocation.grant_id.len(),
        )?;
        let usage = plan_revocation_usage(meta, cmd_req, cost)?;
        write_command_receipt(tx, cmd_req, &result_json, Some(&event_plan.event_id))?;
        write_outbox_event(tx, cmd_req.ctx, &event_plan)?;
        commit_command_usage(tx, meta, &usage, Some(&event_plan))
    } else {
        let cost = command_cost(
            cmd_req.canonical_payload.len(),
            result_json.len(),
            0,
            revocation.grant_id.len(),
        )?;
        let usage = plan_revocation_usage(meta, cmd_req, cost)?;
        write_command_receipt(tx, cmd_req, &result_json, None)?;
        commit_command_usage(tx, meta, &usage, None)
    }
}

fn verify_mint_receipt_and_audit(
    tx: &mut StorageTx<'_>,
    authority: &TrustedAuthority,
    expected: &ExpectedMint<'_>,
    result_json: &str,
) -> Result<GrantAuditEvent, StorageError> {
    let rec: StoredMintReceipt = serde_json::from_str(result_json).map_err(|_| corrupt())?;
    let event = GrantAuditEvent {
        seq: rec.seq,
        event_kind: rec.event_kind,
        decision: rec.decision,
        reason_code: rec.reason_code,
        grant_id: rec.grant_id,
        grant_version: rec.grant_version,
        parent_grant_id: rec.parent_grant_id,
        parent_version: rec.parent_version,
        actor_digest: rec.actor_digest,
        recipient_digest: rec.recipient_digest,
        action_digest: rec.action_digest,
        policy_generation: rec.policy_generation,
        policy_bundle_sha256: rec.policy_bundle_sha256,
        occurred_at_ms: rec.occurred_at_ms,
    };
    validate_audit_event(&event)?;
    if event.event_kind != expected.event_kind
        || event.decision != "recorded"
        || event.reason_code != expected.reason_code
        || event.grant_id != expected.grant_id
        || event.grant_version != 1
        || event.parent_grant_id.as_deref() != expected.parent.map(|(id, _)| id)
        || event.parent_version != expected.parent.map(|(_, ver)| ver)
        || event.actor_digest != expected.actor_digest
        || event.recipient_digest != expected.recipient_digest
        || event.action_digest != none_digest()
        || event.policy_generation != expected.policy.generation
        || event.policy_bundle_sha256 != expected.policy.bundle_sha256
    {
        return Err(corrupt());
    }
    let persisted = load_grant_audit_event(tx, authority, event.seq)?;
    if persisted != event {
        return Err(corrupt());
    }
    Ok(event)
}

fn verify_stored_matches_mint(
    stored: &StoredGrant,
    expected: &ExpectedMint<'_>,
    issued_at_ms: u64,
) -> Result<(), StorageError> {
    let parent_matches = match (stored.parent.as_ref(), expected.parent) {
        (Some((stored_id, stored_ver)), Some((exp_id, exp_ver))) => {
            stored_id == exp_id && *stored_ver == exp_ver
        }
        (None, None) => true,
        _ => false,
    };
    if stored.version != 1
        || !parent_matches
        || &stored.binding != expected.binding
        || stored.token.grant_id != expected.grant_id
        || stored.token.max_trust != expected.max_trust
        || stored.token.allowed_paths.as_slice() != expected.allowed_paths
        || stored.token.budget != expected.budget
        || stored.token.expires_at_ms != expected.expires_at_ms
        || &stored.constraints != expected.constraints
        || &stored.policy != expected.policy
        || stored.issued_at_ms != issued_at_ms
    {
        return Err(corrupt());
    }
    Ok(())
}

fn verify_pins_match_request(paths: &[String], stored: &StoredGrant) -> Result<(), StorageError> {
    let current_pins = resolve_root_pins(paths)?;
    if current_pins != stored.root_pins {
        return Err(deny("GRANT_ROOT_PIN_MISMATCH"));
    }
    Ok(())
}

fn validate_command_context(
    cmd: &GrantCommandContext<'_>,
    expected_profile_id: &str,
) -> Result<(), StorageError> {
    ContractOperationKey::parse(cmd.operation_key.as_str())
        .map_err(|_| deny("GRANT_INVALID_OPERATION_KEY"))?;
    if cmd.trusted.profile_id().as_str() != expected_profile_id {
        return Err(deny("GRANT_PROFILE_MISMATCH"));
    }
    Ok(())
}

fn validate_revoke_request_shape(request: &RevokeGrantRequest) -> Result<(), StorageError> {
    if !is_clean_identifier(&request.grant_id, MAX_GRANT_ID_LEN)
        || request.expected_version == 0
        || request.expected_version > MAX_SAFE_JS_INT
    {
        return Err(deny("GRANT_INVALID_REVOKE_REQUEST"));
    }
    validate_reason_code(&request.reason_code)
}

fn command_request<'a>(
    cmd: &'a GrantCommandContext<'_>,
    method: &'a str,
    canonical_payload: &'a [u8],
) -> CommandRequest<'a> {
    CommandRequest {
        ctx: cmd.trusted,
        method,
        operation_key: cmd.operation_key,
        params_schema_version: cmd.params_schema_version,
        canonical_payload,
    }
}

fn build_canonical_payload(
    method: &str,
    grant_id: &str,
    request_sha256: &str,
) -> Result<Vec<u8>, StorageError> {
    let payload = CanonicalGrantPayload {
        v: 1,
        method,
        grant_id,
        request_sha256,
    };
    serde_json::to_vec(&payload).map_err(|_| deny("GRANT_SERIALIZATION_FAILED"))
}

fn command_cost(
    canonical_len: usize,
    result_len: usize,
    outbox_len: usize,
    grant_id_len: usize,
) -> Result<usize, StorageError> {
    canonical_len
        .checked_add(result_len)
        .and_then(|v| v.checked_add(outbox_len))
        .and_then(|v| v.checked_add(grant_id_len))
        .ok_or_else(|| deny("GRANT_COMMAND_SIZE_OVERFLOW"))
}

fn root_request_sha256(
    trusted: &TrustedContext,
    request: &RootGrantRequest,
    policy: &PolicyBinding,
) -> String {
    let mut w = CanonicalWriter::new(b"guanxi.grant.cmd.mint_root.v1\0");
    w.write_str(trusted.owner_id());
    w.write_str(trusted.profile_id().as_str());
    w.write_str(GRANT_METHOD_MINT_ROOT);
    w.write_str(&request.grant_id);
    write_binding(&mut w, &request.binding);
    w.write_u64(u64::from(request.max_trust as u8));
    write_paths(&mut w, &request.allowed_paths);
    write_budget(&mut w, &request.budget);
    write_opt_u64(&mut w, request.expires_at_ms);
    write_constraints(&mut w, &request.constraints);
    write_policy(&mut w, policy);
    to_lower_hex(&w.finish_sha256())
}

fn child_request_sha256(
    trusted: &TrustedContext,
    caller: &TrustedActorBinding,
    request: &ChildGrantRequest,
    policy: &PolicyBinding,
) -> String {
    let mut w = CanonicalWriter::new(b"guanxi.grant.cmd.mint_subgrant.v1\0");
    w.write_str(trusted.owner_id());
    w.write_str(trusted.profile_id().as_str());
    w.write_str(GRANT_METHOD_MINT_SUBGRANT);
    write_binding(&mut w, caller);
    w.write_str(&request.parent_grant_id);
    w.write_u64(request.parent_version);
    w.write_str(&request.requested_grant_id);
    write_binding(&mut w, &request.recipient);
    w.write_u64(u64::from(request.max_trust as u8));
    write_paths(&mut w, &request.allowed_paths);
    write_budget(&mut w, &request.budget);
    write_opt_u64(&mut w, request.expires_at_ms);
    write_constraints(&mut w, &request.constraints);
    write_policy(&mut w, policy);
    to_lower_hex(&w.finish_sha256())
}

fn revoke_request_sha256(
    trusted: &TrustedContext,
    request: &RevokeGrantRequest,
    policy: &PolicyBinding,
) -> String {
    let mut w = CanonicalWriter::new(b"guanxi.grant.cmd.revoke.v1\0");
    w.write_str(trusted.owner_id());
    w.write_str(trusted.profile_id().as_str());
    w.write_str(GRANT_METHOD_REVOKE);
    w.write_str(&request.grant_id);
    w.write_u64(request.expected_version);
    w.write_str(request.kind.as_str());
    w.write_str(&request.reason_code);
    write_policy(&mut w, policy);
    to_lower_hex(&w.finish_sha256())
}

fn write_opt_str(w: &mut CanonicalWriter, value: Option<&str>) {
    w.write_bool(value.is_some());
    if let Some(s) = value {
        w.write_str(s);
    }
}

fn write_opt_u64(w: &mut CanonicalWriter, value: Option<u64>) {
    w.write_bool(value.is_some());
    if let Some(v) = value {
        w.write_u64(v);
    }
}

fn write_binding(w: &mut CanonicalWriter, b: &TrustedActorBinding) {
    w.write_str(&b.owner_user_id);
    w.write_str(&b.profile_id);
    write_opt_str(w, b.project_id.as_deref());
    w.write_str(&b.session_id);
    w.write_str(&b.task_id);
    w.write_str(&b.node_id);
    w.write_str(&b.area_id);
    w.write_str(&b.recipient_id);
    w.write_str(&b.executor_id);
    w.write_str(&b.executor_version);
    w.write_str(&b.artifact_sha256);
}

fn write_budget(w: &mut CanonicalWriter, b: &BudgetEnvelope) {
    w.write_u64(b.max_usd_micros);
    w.write_u64(b.max_tokens);
    w.write_u64(b.max_wall_time_ms);
    w.write_u64(u64::from(b.max_steps));
}

fn write_paths(w: &mut CanonicalWriter, paths: &[String]) {
    w.write_u64(paths.len() as u64);
    for path in paths {
        w.write_str(path);
    }
}

fn write_constraints(w: &mut CanonicalWriter, c: &GrantConstraints) {
    w.write_u64(c.allowed_actions.len() as u64);
    for action in &c.allowed_actions {
        w.write_str(action_class_tag(*action));
    }
    w.write_u64(c.allowed_egress.len() as u64);
    for egress in &c.allowed_egress {
        w.write_str(egress_zone_tag(*egress));
    }
    w.write_u64(u64::from(taint_rank(c.inherited_taint)));
    w.write_bool(c.owner_local_only);
    w.write_bool(c.allow_sensitive_transfer);
    w.write_bool(c.can_delegate);
}

fn write_policy(w: &mut CanonicalWriter, policy: &PolicyBinding) {
    w.write_u64(policy.generation);
    w.write_str(&policy.bundle_sha256);
}

const fn action_class_tag(action: ActionClass) -> &'static str {
    match action {
        ActionClass::ReadOnly => "read_only",
        ActionClass::DraftLocal => "draft_local",
        ActionClass::ReversibleWorktree => "reversible_worktree",
        ActionClass::ExternalWrite => "external_write",
        ActionClass::CriticalBiometric => "critical_biometric",
        ActionClass::BrowserInput => "browser_input",
    }
}

const fn egress_zone_tag(egress: EgressZone) -> &'static str {
    match egress {
        EgressZone::ZeroEgress => "zero_egress",
        EgressZone::LocalOnly => "local_only",
        EgressZone::SecretVault => "secret_vault",
        EgressZone::AllowlistedExternal => "allowlisted_external",
        EgressZone::PublicWeb => "public_web",
    }
}
