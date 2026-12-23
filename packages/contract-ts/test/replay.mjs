import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { validateAgainstDef } from "./lib/validator.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const schemaPath = path.join(root, "fixtures/schema/guanxi-contract-v0.9.schema.json");
const rpcGoldenPath = path.join(root, "fixtures/golden/v0_9_rpc.json");
const compatGoldenPath = path.join(root, "fixtures/golden/v0_9_n_minus_1_compat.json");

const SAMPLE_KEY = "opk-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d";

function allowsReplaySend(versionPayload) {
  return (
    versionPayload !== null &&
    typeof versionPayload === "object" &&
    !Array.isArray(versionPayload) &&
    Array.isArray(versionPayload.capabilities) &&
    versionPayload.capabilities.includes("rpc_replay_v1")
  );
}

function allowsSafeRetry(receiptPayload) {
  if (!receiptPayload || typeof receiptPayload !== "object" || Array.isArray(receiptPayload)) {
    return false;
  }
  if (receiptPayload.receipt_state !== "rejected_pre_commit") {
    return false;
  }
  if (
    Object.prototype.hasOwnProperty.call(receiptPayload, "replayed") &&
    receiptPayload.replayed !== false
  ) {
    return false;
  }
  if (Object.prototype.hasOwnProperty.call(receiptPayload, "result")) {
    return false;
  }
  if (
    receiptPayload.lease_still_current !== undefined &&
    receiptPayload.lease_still_current !== null
  ) {
    return false;
  }
  const ds = receiptPayload.delivery_state;
  return ds === undefined || ds === null || ds === "not_sent";
}

test("replay #97 schema enforces OperationKey bounds, excludes profile_id, and splits absent state", () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));

  assert.equal(validateAgainstDef(schema, "OperationKey", SAMPLE_KEY).ok, true);
  assert.equal(validateAgainstDef(schema, "OperationKey", "A".repeat(22)).ok, true);
  assert.equal(validateAgainstDef(schema, "OperationKey", "A".repeat(128)).ok, true);
  for (const badKey of [
    "",
    "A".repeat(21),
    "A".repeat(129),
    "opk:9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
    "opk/9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
    "opk%9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
    "opk 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  ]) {
    assert.equal(validateAgainstDef(schema, "OperationKey", badKey).ok, false, `must reject ${badKey}`);
  }

  assert.equal(
    Object.prototype.hasOwnProperty.call(schema.$defs.GetOperationReceiptRequest.properties, "profile_id"),
    false,
  );
  assert.equal(
    schema.$defs.OperationReceiptState.enum.includes("absent"),
    false,
    "OperationReceiptState must exclude absent",
  );
  assert.deepEqual(schema.$defs.AbsentReceiptState.enum, ["absent"]);
  assert.equal(
    Object.prototype.hasOwnProperty.call(schema.$defs.IdempotentRpcRequest.properties.id, "default"),
    false,
    "IdempotentRpcRequest.id must not emit default: null (Missing != Null)",
  );
  assert.equal(
    validateAgainstDef(schema, "IdempotentRpcRequest", {
      jsonrpc: "2.0",
      id: 1,
      method: "task.create",
      params_schema_version: 0,
    }).ok,
    false,
  );
  assert.equal(
    validateAgainstDef(schema, "OperationReceipt", { receipt_state: "absent" }).ok,
    false,
  );
  for (const badMethod of ["", " task.create ", "a\nb", "a\u0000b", "é".repeat(100), "a".repeat(129)]) {
    assert.equal(
      validateAgainstDef(schema, "GetOperationReceiptRequest", {
        method: badMethod,
        operation_key: SAMPLE_KEY,
      }).ok,
      false,
      `must reject method ${JSON.stringify(badMethod)}`,
    );
  }
});

test("replay #97 golden scenarios preserve id semantics, gate old servers, and prevent blind retries", () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
  const rpcDoc = JSON.parse(fs.readFileSync(rpcGoldenPath, "utf8"));
  const compatDoc = JSON.parse(fs.readFileSync(compatGoldenPath, "utf8"));
  const byName = new Map(rpcDoc.cases.map((c) => [c.name, c.payload]));
  const compatByName = new Map(compatDoc.cases.map((c) => [c.name, c.payload]));

  // Same operation_key survives new JSON-RPC id and restart simulation.
  const first = byName.get("idempotent_rpc_request_task_append_journal");
  const retry = byName.get("idempotent_rpc_request_task_append_journal_restart_new_id");
  assert.equal(first.operation_key, retry.operation_key);
  assert.notEqual(first.id, retry.id);
  assert.equal(first.method, retry.method);
  assert.deepEqual(first.params, retry.params);
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", first.params).ok, true);

  // Conflict pairs reuse operation_key with changed params or params_schema_version.
  const conflictParams = byName.get("idempotent_rpc_request_task_append_journal_conflict_params");
  const conflictVer = byName.get("idempotent_rpc_request_task_append_journal_conflict_schema_version");
  assert.equal(conflictParams.operation_key, first.operation_key);
  assert.notDeepEqual(conflictParams.params, first.params);
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", conflictParams.params).ok, true);
  assert.equal(conflictVer.operation_key, first.operation_key);
  assert.notEqual(conflictVer.params_schema_version, first.params_schema_version);
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", conflictVer.params).ok, true);

  // Missing vs explicit null vs value id remain distinct; mutating requests carry full DTO params.
  const notif = byName.get("idempotent_rpc_request_notification_without_id");
  const nullId = byName.get("idempotent_rpc_request_null_id_no_key");
  assert.equal(Object.prototype.hasOwnProperty.call(notif, "id"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(nullId, "id"), true);
  assert.equal(nullId.id, null);
  assert.equal(validateAgainstDef(schema, "TaskSpec", nullId.params).ok, true);
  assert.equal(typeof first.id, "number");

  // Mutating notifications (with or without key) and key without params_schema_version are invalid.
  assert.equal(
    !Object.prototype.hasOwnProperty.call(notif, "operation_key") &&
      !["task.create", "task.append_journal"].includes(notif.method),
    true,
  );
  const legacyReq = compatByName.get("n_minus_1_idempotent_rpc_request_legacy_without_key");
  assert.equal(validateAgainstDef(schema, "TaskSpec", legacyReq.params).ok, true);

  // Old v0.9.0 server without capabilities (or malformed payload) permits zero blind retries.
  const legacyVersion = compatByName.get("n_minus_1_version_capabilities_omitted_capabilities");
  assert.equal(allowsReplaySend(null), false);
  assert.equal(allowsReplaySend(undefined), false);
  assert.equal(allowsReplaySend([]), false);
  assert.equal(allowsReplaySend(legacyVersion), false);
  const newVersion = byName.get("version_capabilities_response_replay_v1");
  assert.equal(allowsReplaySend(newVersion), true);

  // Reverse N-1 compatibility: new messages validate against legacy RpcRequest / VersionResponse.
  const reverseVer = compatByName.get("n_minus_1_reverse_version_capabilities_parsed_as_v0_9");
  const reverseReq = compatByName.get("n_minus_1_reverse_idempotent_request_parsed_as_v0_9");
  assert.equal(validateAgainstDef(schema, "VersionResponse", reverseVer).ok, true);
  assert.equal(validateAgainstDef(schema, "RpcRequest", reverseReq).ok, true);
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", reverseReq.params).ok, true);

  // Uncertain outcomes and contradictory rejected_pre_commit payloads permit zero blind retries.
  let extraEffectsAllowed = 0;
  for (const name of [
    "operation_receipt_committed_replayed",
    "operation_receipt_committed_task_create",
    "operation_receipt_in_progress",
    "operation_receipt_expired_ttl",
    "operation_receipt_storage_unavailable",
  ]) {
    if (allowsSafeRetry(byName.get(name))) {
      extraEffectsAllowed += 1;
    }
  }
  for (const badReceipt of [
    null,
    undefined,
    [],
    { receipt_state: "rejected_pre_commit", delivery_state: "maybe_sent", replayed: false },
    { receipt_state: "rejected_pre_commit", delivery_state: "acked", replayed: false },
    { receipt_state: "rejected_pre_commit", delivery_state: "future_unknown", replayed: false },
    { receipt_state: "rejected_pre_commit", delivery_state: "not_sent", replayed: true },
    { receipt_state: "rejected_pre_commit", delivery_state: "not_sent", replayed: "yes" },
    { receipt_state: "rejected_pre_commit", delivery_state: "not_sent", replayed: 0 },
    { receipt_state: "rejected_pre_commit", delivery_state: "not_sent", replayed: null },
    { receipt_state: "rejected_pre_commit", delivery_state: "not_sent", replayed: undefined },
    { receipt_state: "rejected_pre_commit", delivery_state: "not_sent", result: null },
    { receipt_state: "rejected_pre_commit", delivery_state: "not_sent", lease_still_current: false },
  ]) {
    if (allowsSafeRetry(badReceipt)) {
      extraEffectsAllowed += 1;
    }
  }
  assert.equal(extraEffectsAllowed, 0);
  assert.equal(allowsSafeRetry(byName.get("operation_receipt_rejected_pre_commit")), true);
  assert.equal(allowsSafeRetry({ receipt_state: "rejected_pre_commit", replayed: false }), true);

  // Paired receipt lookups and committed result shapes match task.create / task.append_journal.
  // Local operations without external outbox delivery omit delivery_state (ADR-0007).
  const taskCreateReq = byName.get("idempotent_rpc_request_task_create");
  const taskCreateReceipt = byName.get("operation_receipt_committed_task_create");
  const appendJournalReceipt = byName.get("operation_receipt_committed_replayed");
  assert.equal(Object.prototype.hasOwnProperty.call(taskCreateReceipt, "delivery_state"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(appendJournalReceipt, "delivery_state"), false);
  assert.deepEqual(
    byName.get("rpc_request_operation_get_receipt").params,
    byName.get("get_operation_receipt_request_task_create"),
  );
  assert.equal(
    byName.get("get_operation_receipt_request_task_create").operation_key,
    taskCreateReq.operation_key,
  );
  assert.equal(validateAgainstDef(schema, "TaskRecord", taskCreateReceipt.result).ok, true);
  assert.deepEqual(
    byName.get("rpc_request_operation_get_receipt_append_journal").params,
    byName.get("get_operation_receipt_request_task_append_journal"),
  );
  assert.equal(
    byName.get("get_operation_receipt_request_task_append_journal").operation_key,
    first.operation_key,
  );
  assert.equal(validateAgainstDef(schema, "AppendJournalAck", appendJournalReceipt.result).ok, true);

  // Omitted vs explicit serde(default) fields match DTO schema; null on Vec<String> is rejected.
  const explicitCreate = {
    ...taskCreateReq.params,
    parent_task_id: null,
    acceptance_criteria: [],
    constraints: [],
  };
  assert.equal(validateAgainstDef(schema, "TaskSpec", taskCreateReq.params).ok, true);
  assert.equal(validateAgainstDef(schema, "TaskSpec", explicitCreate).ok, true);
  assert.deepEqual(explicitCreate, taskCreateReceipt.result.spec);
  for (const vecField of ["acceptance_criteria", "constraints"]) {
    assert.equal(validateAgainstDef(schema, "TaskSpec", { ...explicitCreate, [vecField]: null }).ok, false);
  }
  const explicitJournal = { ...first.params, artifacts: [], verdict: null };
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", explicitJournal).ok, true);
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", { ...explicitJournal, artifacts: null }).ok, false);
  const verdictOmitted = { ...first.params, verdict: { outcome: "pass", reason: "ok" } };
  const verdictExplicit = {
    ...first.params,
    verdict: {
      outcome: "pass",
      reason: "ok",
      checks_passed: [],
      checks_failed: [],
      evidence_refs: [],
    },
  };
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", verdictOmitted).ok, true);
  assert.equal(validateAgainstDef(schema, "TaskJournalEntry", verdictExplicit).ok, true);
  assert.equal(
    validateAgainstDef(schema, "TaskJournalEntry", {
      ...verdictExplicit,
      verdict: { ...verdictExplicit.verdict, checks_passed: null },
    }).ok,
    false,
  );

  // Error envelopes: -32006 carries strictly absent (including foreign owner); -32001 omits data (including revoked access).
  for (const name of ["rpc_error_response_receipt_absent", "rpc_error_response_receipt_foreign_owner"]) {
    const err = byName.get(name);
    assert.equal(err.error.code, -32006);
    assert.deepEqual(err.error.data, { receipt_state: "absent" });
  }
  for (const name of ["rpc_error_response_receipt_policy_denied", "rpc_error_response_receipt_revoked_access"]) {
    const err = byName.get(name);
    assert.equal(err.error.code, -32001);
    assert.equal(err.error.data, undefined);
  }

  assert.equal(byName.get("rpc_error_response_receipt_idempotency_conflict").error.code, -32008);
  assert.equal(byName.get("rpc_error_response_receipt_method_not_found").error.code, -32601);
});
