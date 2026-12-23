import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as contract from "../src/index.ts";
import {
  decodeJsonPointerSegment,
  deepEqual,
  validateAgainstDef,
  validateAgainstSchema,
} from "./lib/validator.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const schemaPath = path.join(root, "fixtures/schema/guanxi-contract-v0.9.schema.json");
const goldenDir = path.join(root, "fixtures/golden");

const COMPAT_FILE = "v0_9_n_minus_1_compat.json";
const EXPECTED_CANONICAL_FILES = [
  "v0_9_agui.json",
  "v0_9_capability.json",
  "v0_9_governor.json",
  "v0_9_intake.json",
  "v0_9_memory_otel.json",
  "v0_9_mesh_ops.json",
  "v0_9_policy.json",
  "v0_9_rpc.json",
  "v0_9_task_handoff.json",
  "v0_9_vault_ipc.json",
];
const EXPECTED_V09_FILES = [...EXPECTED_CANONICAL_FILES, COMPAT_FILE].sort();

const MAX_ABS_SAFE_EXPONENT = 1000;
const NUMBER_TOKEN_RE = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/;

/**
 * Enforces exact conversion of integer values across plain integers, decimal floats
 * (e.g. `9007199254740993.0`), and scientific notation (e.g. `1e25`), while rejecting
 * excessive exponents (e.g. `1e999999`) before allocating any `BigInt`.
 */
function verifyExactIntegerToken(source, value, file) {
  const m = NUMBER_TOKEN_RE.exec(source);
  if (!m) {
    throw new Error(`${file}: malformed numeric token "${source}"`);
  }
  const [, sign, intPart, fracPart = "", expStr = "0"] = m;
  const expUnsigned = expStr.replace(/^[+-]/, "").replace(/^0+/, "") || "0";
  if (expUnsigned.length > 6) {
    throw new Error(`${file}: excessive exponent in number "${source}"`);
  }
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || Math.abs(exp) > MAX_ABS_SAFE_EXPONENT) {
    throw new Error(`${file}: excessive exponent in number "${source}"`);
  }
  if (!Number.isFinite(value)) {
    throw new Error(`${file}: non-finite number "${source}"`);
  }

  let digits = (intPart + fracPart).replace(/^0+/, "");
  if (digits.length === 0) {
    if (value !== 0) {
      throw new Error(`${file}: integer lost precision during JSON.parse`);
    }
    return;
  }
  let shift = exp - fracPart.length;
  const trimmed = digits.replace(/0+$/, "");
  shift += digits.length - trimmed.length;
  if (shift < 0) {
    // Non-integer fractional value (e.g. 1.5)
    return;
  }
  if (shift > MAX_ABS_SAFE_EXPONENT || trimmed.length + shift > MAX_ABS_SAFE_EXPONENT) {
    throw new Error(`${file}: excessive exponent in number "${source}"`);
  }
  const exactInt = BigInt(sign + trimmed) * 10n ** BigInt(shift);
  if (!Number.isInteger(value) || BigInt(value) !== exactInt) {
    throw new Error(`${file}: integer lost precision during JSON.parse`);
  }
}

function readGolden(raw, file) {
  return JSON.parse(raw, (_key, value, context) => {
    if (typeof value === "number" && context && typeof context.source === "string") {
      verifyExactIntegerToken(context.source, value, file);
    }
    return value;
  });
}

/**
 * Lightweight token-aligned parser over already JSON.parse-validated text that captures the
 * raw source text of every numeric literal so decimal/exponent syntax (`1.0`, `1e2`) can be
 * rejected on fields whose JSON Schema type is `"integer"` (matching Rust `serde_json`).
 */
function parseJsonNumberSyntaxTree(raw) {
  let i = 0;
  function skipWs() {
    while (i < raw.length && /\s/.test(raw[i])) i += 1;
  }
  function parseString() {
    const start = i;
    i += 1;
    while (i < raw.length) {
      if (raw[i] === "\\") {
        i += 2;
        continue;
      }
      if (raw[i] === '"') {
        i += 1;
        return JSON.parse(raw.slice(start, i));
      }
      i += 1;
    }
    throw new Error("unterminated string in syntax scan");
  }
  function parseValue() {
    skipWs();
    const ch = raw[i];
    if (ch === "{") {
      i += 1;
      const obj = Object.create(null);
      skipWs();
      if (raw[i] === "}") {
        i += 1;
        return obj;
      }
      while (i < raw.length) {
        skipWs();
        const key = parseString();
        skipWs();
        i += 1; // ':'
        obj[key] = parseValue();
        skipWs();
        if (raw[i] === ",") {
          i += 1;
          continue;
        }
        i += 1; // '}'
        return obj;
      }
    }
    if (ch === "[") {
      i += 1;
      const arr = [];
      skipWs();
      if (raw[i] === "]") {
        i += 1;
        return arr;
      }
      while (i < raw.length) {
        arr.push(parseValue());
        skipWs();
        if (raw[i] === ",") {
          i += 1;
          continue;
        }
        i += 1; // ']'
        return arr;
      }
    }
    if (ch === '"') {
      parseString();
      return null;
    }
    if (ch === "t") {
      i += 4;
      return null;
    }
    if (ch === "f") {
      i += 5;
      return null;
    }
    if (ch === "n") {
      i += 4;
      return null;
    }
    const start = i;
    while (i < raw.length && /[-+0-9.eE]/.test(raw[i])) i += 1;
    return raw.slice(start, i);
  }
  return parseValue();
}

function assertStrictIntegerSyntax(rootSchema, schema, value, syntaxNode, path, activeRefs = new Map(), depth = 0) {
  const errors = [];
  if (depth > 256 || typeof schema !== "object" || schema === null) {
    return errors;
  }

  if (Object.prototype.hasOwnProperty.call(schema, "$ref")) {
    const rawDefName = schema.$ref.slice("#/$defs/".length);
    const defName = decodeJsonPointerSegment(rawDefName);
    let seen = activeRefs.get(defName);
    if (!seen || !seen.has(value)) {
      if (!seen) {
        seen = new Set();
        activeRefs.set(defName, seen);
      }
      seen.add(value);
      try {
        errors.push(
          ...assertStrictIntegerSyntax(
            rootSchema,
            rootSchema.$defs[defName],
            value,
            syntaxNode,
            path,
            activeRefs,
            depth + 1,
          ),
        );
      } finally {
        seen.delete(value);
        if (seen.size === 0) activeRefs.delete(defName);
      }
    }
  }

  const ty = schema.type;
  const requiresIntegerSyntax =
    ty === "integer" ||
    (Array.isArray(ty) && ty.includes("integer") && !ty.includes("number"));
  if (
    requiresIntegerSyntax &&
    typeof value === "number" &&
    typeof syntaxNode === "string" &&
    /[.eE]/.test(syntaxNode)
  ) {
    errors.push(`${path}: decimal/exponent syntax "${syntaxNode}" rejected for integer schema field`);
  }

  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf) {
      errors.push(
        ...assertStrictIntegerSyntax(rootSchema, sub, value, syntaxNode, path, activeRefs, depth + 1),
      );
    }
  }
  for (const combKey of ["anyOf", "oneOf"]) {
    if (Array.isArray(schema[combKey])) {
      for (const sub of schema[combKey]) {
        if (validateAgainstSchema(rootSchema, sub, value, path).ok) {
          errors.push(
            ...assertStrictIntegerSyntax(rootSchema, sub, value, syntaxNode, path, activeRefs, depth + 1),
          );
        }
      }
    }
  }

  if (Array.isArray(value) && Array.isArray(syntaxNode)) {
    let startItemsAt = 0;
    if (Array.isArray(schema.prefixItems)) {
      startItemsAt = schema.prefixItems.length;
      for (let i = 0; i < Math.min(value.length, schema.prefixItems.length); i += 1) {
        errors.push(
          ...assertStrictIntegerSyntax(
            rootSchema,
            schema.prefixItems[i],
            value[i],
            syntaxNode[i],
            `${path}[${i}]`,
            activeRefs,
            depth + 1,
          ),
        );
      }
    }
    if (Object.prototype.hasOwnProperty.call(schema, "items")) {
      for (let i = startItemsAt; i < value.length; i += 1) {
        errors.push(
          ...assertStrictIntegerSyntax(
            rootSchema,
            schema.items,
            value[i],
            syntaxNode[i],
            `${path}[${i}]`,
            activeRefs,
            depth + 1,
          ),
        );
      }
    }
  }

  if (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    syntaxNode !== null &&
    typeof syntaxNode === "object" &&
    !Array.isArray(syntaxNode)
  ) {
    const props = schema.properties || null;
    if (props) {
      for (const [key, propSchema] of Object.entries(props)) {
        if (Object.prototype.hasOwnProperty.call(value, key)) {
          errors.push(
            ...assertStrictIntegerSyntax(
              rootSchema,
              propSchema,
              value[key],
              syntaxNode[key],
              `${path}.${key}`,
              activeRefs,
              depth + 1,
            ),
          );
        }
      }
    }
    if (Object.prototype.hasOwnProperty.call(schema, "additionalProperties")) {
      for (const [key, val] of Object.entries(value)) {
        if (!props || !Object.prototype.hasOwnProperty.call(props, key)) {
          errors.push(
            ...assertStrictIntegerSyntax(
              rootSchema,
              schema.additionalProperties,
              val,
              syntaxNode[key],
              `${path}.${key}`,
              activeRefs,
              depth + 1,
            ),
          );
        }
      }
    }
  }

  return errors;
}

function hasFutureKeyRecursive(val) {
  if (val === null || typeof val !== "object") {
    return false;
  }
  if (Array.isArray(val)) {
    return val.some(hasFutureKeyRecursive);
  }
  return Object.entries(val).some(([k, v]) => k.startsWith("future_") || hasFutureKeyRecursive(v));
}

test("shared golden integers survive JSON.parse exactly and reject decimal/exponent syntax on integer fields", () => {
  assert.throws(() => readGolden('{"id":9007199254740993}', "probe"), /lost precision/);
  assert.throws(() => readGolden('{"id":9007199254740993.0}', "probe"), /lost precision/);
  assert.throws(() => readGolden('{"id":1e25}', "probe"), /lost precision/);
  assert.throws(() => readGolden('{"id":1e999999}', "probe"), /excessive exponent/);
  assert.throws(() => readGolden('{"id":1e-999999}', "probe"), /excessive exponent/);
  assert.equal(readGolden('{"id":"9007199254740993"}', "probe").id, "9007199254740993");
  assert.equal(readGolden("9007199254740992", "probe"), 2 ** 53);
  assert.equal(readGolden("1.5", "probe"), 1.5);
  assert.equal(readGolden("0.0", "probe"), 0);
  assert.equal(readGolden("1e3", "probe"), 1000);

  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
  for (const raw of ["1.0", "1e2", "1.0e1"]) {
    const val = readGolden(raw, "probe");
    const syn = parseJsonNumberSyntaxTree(raw);
    const errs = assertStrictIntegerSyntax(schema, { $ref: "#/$defs/FencingEpoch" }, val, syn, "FencingEpoch");
    assert.ok(errs.length > 0, `expected integer syntax rejection for ${raw}`);
  }
  const floatVal = readGolden("0.95", "probe");
  const floatSyn = parseJsonNumberSyntaxTree("0.95");
  assert.deepEqual(
    assertStrictIntegerSyntax(schema, { type: "number" }, floatVal, floatSyn, "confidence"),
    [],
  );
});

test("all canonical v0_9_*.json fixtures cover 100% of $defs and N-1 compat scenarios validate", () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
  assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");

  const actualFiles = fs
    .readdirSync(goldenDir)
    .filter((f) => f.startsWith("v0_9_") && f.endsWith(".json"))
    .sort();
  assert.deepEqual(actualFiles, EXPECTED_V09_FILES);

  const expectedDefs = Object.keys(schema.$defs).sort();
  const coveredDefs = new Set();
  let totalCases = 0;

  for (const fileName of actualFiles) {
    const raw = fs.readFileSync(path.join(goldenDir, fileName), "utf8");
    const envelope = readGolden(raw, fileName);
    const syntaxTree = parseJsonNumberSyntaxTree(raw);

    assert.equal(envelope.contract_version, contract.CONTRACT_VERSION, `${fileName}: version`);
    assert.ok(Array.isArray(envelope.cases) && envelope.cases.length > 0, `${fileName}: cases`);

    const seenNames = new Set();
    for (let idx = 0; idx < envelope.cases.length; idx += 1) {
      const entry = envelope.cases[idx];
      const payloadSyntax = syntaxTree.cases[idx].payload;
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

      const encodedDef = entry.def.replace(/~/g, "~0").replace(/\//g, "~1");
      const intErrs = assertStrictIntegerSyntax(
        schema,
        { $ref: `#/$defs/${encodedDef}` },
        entry.payload,
        payloadSyntax,
        `${fileName}/${entry.name}`,
      );
      assert.deepEqual(intErrs, [], `${fileName}/${entry.name}: ${intErrs.join("; ")}`);

      if (fileName !== COMPAT_FILE) {
        coveredDefs.add(entry.def);
      }
      totalCases += 1;
    }

    if (fileName === COMPAT_FILE) {
      const requiredCompat = [
        ["TaskSpec", null, ["parent_task_id", "constraints", "acceptance_criteria"]],
        ["PolicyRequestContext", null, ["taint_level", "target_origin", "sensitivity_class"]],
        ["VaultResolveRequest", null, ["target_host", "target_origin", "sensitivity_class"]],
        ["PeerRevokeCommand", null, ["sla_ms"]],
        ["StructuredPanelNode", "card", ["children"]],
        ["StructuredPanelNode", "action_button", ["style"]],
        ["RpcResponse", null, []],
        ["DomainTrustBinding", null, ["peer_scope", "revoked", "allowed_methods", "path_prefixes"]],
        ["VersionCapabilitiesResponse", null, ["capabilities"]],
        ["IdempotentRpcRequest", null, ["operation_key", "params_schema_version"]],
        ["GetOperationReceiptRequest", null, []],
        [
          "OperationReceipt",
          null,
          [
            "delivery_state",
            "replayed",
            "result",
            "approval_id",
            "approval_status",
            "lease_still_current",
          ],
        ],
      ];
      for (const [def, nodeType, omittedFields] of requiredCompat) {
        assert.ok(
          envelope.cases.some(
            (c) =>
              c.def === def &&
              (nodeType === null || c.payload.node_type === nodeType) &&
              hasFutureKeyRecursive(c.payload) &&
              omittedFields.every((k) => !Object.prototype.hasOwnProperty.call(c.payload, k)),
          ),
          `missing N-1 compat scenario for ${def} (node_type=${String(nodeType)})`,
        );
      }
      assert.ok(
        envelope.cases.some(
          (c) =>
            c.def === "PolicyRequestContext" &&
            c.payload.web_tainted === true &&
            c.payload.taint_level === "clean_user_intent",
        ),
        "missing contradictory PolicyRequestContext N-1 scenario",
      );
      assert.ok(
        envelope.cases.some(
          (c) =>
            c.def === "RpcResponse" &&
            hasFutureKeyRecursive(c.payload) &&
            Object.prototype.hasOwnProperty.call(c.payload, "error"),
        ),
        "missing RpcResponse::Err N-1 scenario with future_* extension",
      );
    }
  }

  assert.deepEqual(
    [...coveredDefs].sort(),
    expectedDefs,
    "canonical v0_9_*.json fixtures (excluding compat) must cover 100% of schema $defs",
  );

  console.log(
    `contract-ts golden OK · version=${contract.CONTRACT_VERSION}, defs=${expectedDefs.length}, ` +
      `files=${actualFiles.length}, cases=${totalCases}, validator=Draft2020-12(fail-closed), ` +
      `0-drift=enforced-by-generate_contract--check`,
  );
});

test("Draft 2020-12 validator negative self-tests catch mutated enum, cycles, depth, invalid pattern, Date, ~1/~0, and uniqueItems", () => {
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
  assert.equal(
    validateAgainstSchema(schema, refWithSiblings, {
      key: "wrong_key",
      value: "ok",
      extra_tag: "v1",
    }).ok,
    false,
  );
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

  // 7. Fail-closed throw on unsupported keywords, bad types, malformed bounds, invalid pattern (even for non-string), dangling $ref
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
  assert.throws(
    () => validateAgainstSchema(schema, { pattern: "[" }, 42),
    /invalid regex pattern/,
  );

  // 8. F-16: cyclic $ref, depth 3,000 StructuredPanelNode, diamond $ref, valid depth 32
  const cyclicSchema = {
    $defs: {
      Loop: { $ref: "#/$defs/Loop" },
    },
  };
  const cyclicRes = validateAgainstDef(cyclicSchema, "Loop", {});
  assert.equal(cyclicRes.ok, false);
  assert.ok(cyclicRes.errors.some((e) => e.includes("cyclic $ref")));

  let deep3000 = { node_type: "markdown", text: "leaf" };
  for (let i = 0; i < 3000; i += 1) {
    deep3000 = { node_type: "card", title: "c", children: [deep3000] };
  }
  const deepRes = validateAgainstDef(schema, "StructuredPanelNode", deep3000);
  assert.equal(deepRes.ok, false);
  assert.ok(deepRes.errors.some((e) => e.includes("MAX_VALIDATION_DEPTH")));

  let valid32 = { node_type: "markdown", text: "leaf" };
  for (let i = 0; i < 31; i += 1) {
    valid32 = { node_type: "card", title: "c", children: [valid32] };
  }
  assert.equal(validateAgainstDef(schema, "StructuredPanelNode", valid32).ok, true);

  const sharedLeaf = { key: "k", value: "v" };
  const diamondSchema = {
    $defs: {
      KeyValueItem: schema.$defs.KeyValueItem,
      Pair: {
        type: "object",
        properties: {
          a: { $ref: "#/$defs/KeyValueItem" },
          b: { $ref: "#/$defs/KeyValueItem" },
        },
        required: ["a", "b"],
      },
    },
  };
  assert.equal(
    validateAgainstDef(diamondSchema, "Pair", { a: sharedLeaf, b: sharedLeaf }).ok,
    true,
  );

  // 9. F-50: Date rejected by type: "object", deepEqual distinguishes distinct Dates, ~1/~0 JSON Pointer, uniqueItems dedup
  assert.equal(validateAgainstSchema(schema, { type: "object" }, new Date(1)).ok, false);
  assert.equal(deepEqual(new Date(1), new Date(2)), false);
  assert.equal(decodeJsonPointerSegment("a~1b~0c"), "a/b~c");
  assert.throws(() => decodeJsonPointerSegment("bad~2"), /Invalid JSON Pointer escape/);

  const pointerSchema = {
    $defs: {
      "a/b~c": { type: "string", const: "ok" },
    },
  };
  assert.equal(validateAgainstSchema(pointerSchema, { $ref: "#/$defs/a~1b~0c" }, "ok").ok, true);
  assert.equal(validateAgainstSchema(pointerSchema, { $ref: "#/$defs/a~1b~0c" }, "no").ok, false);

  const dupRes = validateAgainstSchema(schema, { type: "array", uniqueItems: true }, [1, 1, 1]);
  assert.equal(dupRes.ok, false);
  assert.equal(dupRes.errors.length, 2, `expected deduplicated duplicate errors, got: ${dupRes.errors}`);

  // 10. Draft 2020-12 prefixItems semantics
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

  // 11. Compatible properties + additionalProperties
  const compatPropsMap = {
    type: "object",
    properties: { id: { type: "integer" } },
    required: ["id"],
    additionalProperties: { type: "number" },
  };
  assert.equal(validateAgainstSchema(schema, compatPropsMap, { id: 1, count: 2.5 }).ok, true);
  assert.equal(validateAgainstSchema(schema, compatPropsMap, { id: 1, count: "bad" }).ok, false);
});
