import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as contract from "../src/index.ts";
import { validateAgainstDef, validateAgainstSchema } from "./lib/validator.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const schemaPath = path.join(root, "fixtures/schema/guanxi-contract-v0.9.schema.json");
const goldenDir = path.join(root, "fixtures/golden");

const EXPECTED_V09_FILES = [
  "v0_9_agui.json",
  "v0_9_capability.json",
  "v0_9_governor.json",
  "v0_9_intake.json",
  "v0_9_memory_otel.json",
  "v0_9_mesh_ops.json",
  "v0_9_n_minus_1_compat.json",
  "v0_9_policy.json",
  "v0_9_rpc.json",
  "v0_9_task_handoff.json",
  "v0_9_vault_ipc.json",
];

// Only enforce exact conversion of integer tokens in shared golden examples. This does
// not shrink the Rust u64 wire range or alter the JSON Schema "integer" definition.
function readGolden(raw, file) {
  return JSON.parse(raw, (_key, value, context) => {
    if (typeof value === "number" && /^-?[0-9]+$/.test(context.source)) {
      if (!Number.isInteger(value) || BigInt(value) !== BigInt(context.source)) {
        throw new Error(`${file}: integer lost precision during JSON.parse`);
      }
    }
    return value;
  });
}

test("shared golden integers must survive JSON.parse exactly", () => {
  assert.throws(() => readGolden('{"id":9007199254740993}', "probe"), /lost precision/);
  assert.equal(readGolden('{"id":"9007199254740993"}', "probe").id, "9007199254740993");
  assert.equal(readGolden("9007199254740992", "probe"), 2 ** 53);
});

test("all 11 v0_9_*.json golden fixtures validate against Draft 2020-12 JSON Schema $defs", () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
  assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");

  const actualFiles = fs
    .readdirSync(goldenDir)
    .filter((f) => f.startsWith("v0_9_") && f.endsWith(".json"))
    .sort();
  assert.deepEqual(actualFiles, EXPECTED_V09_FILES);

  let totalCases = 0;
  for (const fileName of actualFiles) {
    const raw = fs.readFileSync(path.join(goldenDir, fileName), "utf8");
    const envelope = readGolden(raw, fileName);

    assert.equal(envelope.contract_version, contract.CONTRACT_VERSION, `${fileName}: version`);
    assert.ok(Array.isArray(envelope.cases) && envelope.cases.length > 0, `${fileName}: cases`);

    const seenNames = new Set();
    for (const entry of envelope.cases) {
      assert.equal(typeof entry.name, "string", `${fileName}: case.name`);
      assert.ok(!seenNames.has(entry.name), `${fileName}: duplicate case name ${entry.name}`);
      seenNames.add(entry.name);

      assert.equal(typeof entry.def, "string", `${fileName}/${entry.name}: case.def`);
      assert.ok(
        Object.prototype.hasOwnProperty.call(schema.$defs, entry.def),
        `${fileName}/${entry.name}: missing $defs/${entry.def}`,
      );
      assert.ok(
        Object.prototype.hasOwnProperty.call(entry, "payload"),
        `${fileName}/${entry.name}: missing payload`,
      );

      const res = validateAgainstDef(schema, entry.def, entry.payload);
      assert.ok(
        res.ok,
        `${fileName}/${entry.name} (#/$defs/${entry.def}) failed schema validation:\n${res.errors.join("\n")}`,
      );
      totalCases += 1;
    }
  }

  console.log(
    `contract-ts golden OK · version=${contract.CONTRACT_VERSION}, defs=${Object.keys(schema.$defs).length}, ` +
      `files=${actualFiles.length}, cases=${totalCases}, validator=Draft2020-12(fail-closed), ` +
      `0-drift=enforced-by-generate_contract--check`,
  );
});

test("Draft 2020-12 validator negative self-tests catch mutated enum, missing required, bad type, $ref+siblings, XOR, and unsupported keywords", () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));

  // 1. Mutated enum
  assert.equal(validateAgainstDef(schema, "MemoryTier", "BROKEN").ok, false);

  // 2. Missing required field
  const incompleteTaskSpec = {
    task_id: "task-bad-1",
    budget: {
      max_usd_micros: 100,
      max_tokens: 100,
      max_wall_time_ms: 100,
      max_steps: 1,
    },
    locality: "migratable",
    lease_scope: "LocalSingleNode",
    // missing required `goal`
  };
  assert.equal(validateAgainstDef(schema, "TaskSpec", incompleteTaskSpec).ok, false);

  // 3. Wrong field type (string or non-integer float where integer required)
  assert.equal(validateAgainstDef(schema, "FencingEpoch", "7").ok, false);
  assert.equal(validateAgainstDef(schema, "FencingEpoch", 1.5).ok, false);

  // 4. Conjunctive $ref + sibling properties & required (Draft 2020-12)
  const refWithSiblings = {
    $ref: "#/$defs/KeyValueItem",
    properties: {
      key: { type: "string", const: "expected_key" },
      extra_tag: { type: "string", const: "v1" },
    },
    required: ["extra_tag"],
  };
  assert.equal(
    validateAgainstSchema(schema, refWithSiblings, {
      key: "expected_key",
      value: "ok",
      extra_tag: "v1",
    }).ok,
    true,
  );
  // Matches $ref KeyValueItem, fails sibling const on `key`
  assert.equal(
    validateAgainstSchema(schema, refWithSiblings, {
      key: "wrong_key",
      value: "ok",
      extra_tag: "v1",
    }).ok,
    false,
  );
  // Matches $ref KeyValueItem, fails sibling `required`
  assert.equal(
    validateAgainstSchema(schema, refWithSiblings, {
      key: "expected_key",
      value: "ok",
    }).ok,
    false,
  );

  // 5. RpcResponse strict XOR rejects simultaneous result + error: null
  assert.equal(
    validateAgainstDef(schema, "RpcResponse", {
      jsonrpc: "2.0",
      id: 1,
      result: { ok: true },
      error: null,
    }).ok,
    false,
  );

  // 6. Annotation-only empty schema behaves as `true`; boolean `false` always rejects
  assert.equal(
    validateAgainstSchema(schema, { description: "any json", default: null }, { nested: [1, true, null] }).ok,
    true,
  );
  assert.equal(validateAgainstSchema(schema, false, "anything").ok, false);

  // 7. Fail-closed throw on unsupported structural keywords (even in a later anyOf branch or
  //    inside an omitted optional property), unknown 2nd type entry, malformed bounds, and dangling $ref
  assert.throws(
    () => validateAgainstSchema(schema, { not: { type: "string" } }, 42),
    /unsupported JSON Schema keyword "not"/,
  );
  assert.throws(
    () =>
      validateAgainstSchema(
        schema,
        { anyOf: [{ type: "string" }, { not: { type: "number" } }] },
        "matches-first-branch",
      ),
    /unsupported JSON Schema keyword "not"/,
  );
  assert.throws(
    () =>
      validateAgainstSchema(
        schema,
        { type: "object", properties: { omitted: { not: { type: "string" } } } },
        {},
      ),
    /unsupported JSON Schema keyword "not"/,
  );
  assert.throws(
    () => validateAgainstSchema(schema, { type: ["string", "bogus"] }, "matches-first-type"),
    /unsupported JSON Schema type "bogus"/,
  );
  assert.throws(
    () => validateAgainstSchema(schema, { type: "number", minimum: "0" }, 1),
    /"minimum" must be a finite number/,
  );
  assert.throws(
    () => validateAgainstSchema(schema, { $ref: "#/$defs/DoesNotExist" }, {}),
    /dangling \$ref/,
  );

  // 8. Draft 2020-12 prefixItems semantics across lengths 0, 1, 2, 3 (matching emitter TS unions/tuples)
  const fixedTuple = {
    type: "array",
    prefixItems: [{ type: "string" }, { type: "integer" }],
    items: false,
    minItems: 2,
  };
  assert.equal(validateAgainstSchema(schema, fixedTuple, []).ok, false);
  assert.equal(validateAgainstSchema(schema, fixedTuple, ["x"]).ok, false);
  assert.equal(validateAgainstSchema(schema, fixedTuple, ["x", 1]).ok, true);
  assert.equal(validateAgainstSchema(schema, fixedTuple, ["x", 1, true]).ok, false);

  const optionalPrefixTuple = {
    type: "array",
    prefixItems: [{ type: "string" }, { type: "integer" }],
    items: false,
  };
  assert.equal(validateAgainstSchema(schema, optionalPrefixTuple, []).ok, true);
  assert.equal(validateAgainstSchema(schema, optionalPrefixTuple, ["x"]).ok, true);
  assert.equal(validateAgainstSchema(schema, optionalPrefixTuple, ["x", 1]).ok, true);
  assert.equal(validateAgainstSchema(schema, optionalPrefixTuple, ["x", 1, true]).ok, false);

  const openTupleWithMin = {
    type: "array",
    prefixItems: [{ type: "string" }],
    items: { type: "boolean" },
    minItems: 1,
  };
  assert.equal(validateAgainstSchema(schema, openTupleWithMin, []).ok, false);
  assert.equal(validateAgainstSchema(schema, openTupleWithMin, ["x"]).ok, true);
  assert.equal(validateAgainstSchema(schema, openTupleWithMin, ["x", true]).ok, true);
  assert.equal(validateAgainstSchema(schema, openTupleWithMin, ["x", true, false]).ok, true);
  assert.equal(validateAgainstSchema(schema, openTupleWithMin, ["x", 1]).ok, false);

  const openTupleWithoutMin = {
    type: "array",
    prefixItems: [{ type: "string" }],
    items: { type: "boolean" },
  };
  assert.equal(validateAgainstSchema(schema, openTupleWithoutMin, []).ok, true);
  assert.equal(validateAgainstSchema(schema, openTupleWithoutMin, ["x"]).ok, true);
  assert.equal(validateAgainstSchema(schema, openTupleWithoutMin, ["x", true]).ok, true);
  assert.equal(validateAgainstSchema(schema, openTupleWithoutMin, ["x", true, false]).ok, true);

  // 9. Compatible properties + additionalProperties
  const compatPropsMap = {
    type: "object",
    properties: { id: { type: "integer" } },
    required: ["id"],
    additionalProperties: { type: "number" },
  };
  assert.equal(validateAgainstSchema(schema, compatPropsMap, { id: 1, count: 2.5 }).ok, true);
  assert.equal(validateAgainstSchema(schema, compatPropsMap, { id: 1, count: "bad" }).ok, false);
});
