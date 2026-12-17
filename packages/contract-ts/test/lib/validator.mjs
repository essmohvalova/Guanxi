/**
 * Zero-dependency fail-closed JSON Schema Draft 2020-12 subset validator matching
 * the `schemars` v1 keyword surface emitted by `crates/guanxi-contract`.
 *
 * - Validates the entire reachable schema graph up front (`assertSchemaSupported`) so
 *   unsupported keywords, unknown `type` entries, malformed bounds, or dangling `$ref`s
 *   inside omitted optional properties or unmatched branches always fail closed.
 * - Evaluates `$ref` conjunctively alongside sibling structural keywords (`properties`,
 *   `required`, `additionalProperties`, `type`, `allOf`, `anyOf`, `oneOf`, etc.).
 * - Treats boolean schema `true` and annotation-only objects (0 structural keywords) as valid.
 */

const ANNOTATION_KEYS = new Set([
  "$schema",
  "$id",
  "$defs",
  "title",
  "description",
  "default",
  "format",
  "examples",
  "deprecated",
  "readOnly",
  "writeOnly",
  "$comment",
]);

const STRUCTURAL_KEYS = new Set([
  "$ref",
  "type",
  "const",
  "enum",
  "minimum",
  "maximum",
  "exclusiveMinimum",
  "exclusiveMaximum",
  "minLength",
  "maxLength",
  "pattern",
  "minItems",
  "maxItems",
  "uniqueItems",
  "items",
  "prefixItems",
  "required",
  "properties",
  "additionalProperties",
  "allOf",
  "anyOf",
  "oneOf",
]);

const VALID_JSON_SCHEMA_TYPES = new Set([
  "null",
  "boolean",
  "string",
  "array",
  "object",
  "number",
  "integer",
]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function deepEqual(a, b) {
  if (a === b) {
    return true;
  }
  if (a === null || b === null || typeof a !== typeof b) {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqual(a[i], b[i])) {
        return false;
      }
    }
    return true;
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) {
      return false;
    }
    for (const k of keysA) {
      if (!Object.prototype.hasOwnProperty.call(b, k) || !deepEqual(a[k], b[k])) {
        return false;
      }
    }
    return true;
  }
  return false;
}

function matchesSingleType(typeName, instance) {
  switch (typeName) {
    case "null":
      return instance === null;
    case "boolean":
      return typeof instance === "boolean";
    case "string":
      return typeof instance === "string";
    case "array":
      return Array.isArray(instance);
    case "object":
      return isPlainObject(instance);
    case "number":
      return typeof instance === "number" && Number.isFinite(instance);
    case "integer":
      return typeof instance === "number" && Number.isInteger(instance);
    default:
      throw new Error(`Unsupported JSON Schema type "${typeName}"`);
  }
}

export function assertSchemaSupported(rootSchema, schema, path = "$", visitedDefs = new Set()) {
  if (typeof schema === "boolean") {
    return;
  }
  if (!isPlainObject(schema)) {
    throw new Error(`${path}: invalid JSON Schema node (expected boolean or object)`);
  }

  for (const key of Object.keys(schema)) {
    if (!ANNOTATION_KEYS.has(key) && !STRUCTURAL_KEYS.has(key)) {
      throw new Error(`${path}: unsupported JSON Schema keyword "${key}" (fail-closed)`);
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "$ref")) {
    const refStr = schema.$ref;
    if (typeof refStr !== "string" || !refStr.startsWith("#/$defs/")) {
      throw new Error(`${path}: unsupported external or non-$defs $ref "${String(refStr)}"`);
    }
    const defName = refStr.slice("#/$defs/".length);
    const defs = rootSchema && rootSchema.$defs;
    if (!isPlainObject(defs) || !Object.prototype.hasOwnProperty.call(defs, defName)) {
      throw new Error(`${path}: dangling $ref to missing $defs/${defName}`);
    }
    if (!visitedDefs.has(defName)) {
      visitedDefs.add(defName);
      assertSchemaSupported(rootSchema, defs[defName], `#/$defs/${defName}`, visitedDefs);
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "enum") && !Array.isArray(schema.enum)) {
    throw new Error(`${path}: "enum" must be an array`);
  }

  if (Object.prototype.hasOwnProperty.call(schema, "type")) {
    const ty = schema.type;
    if (typeof ty === "string") {
      if (!VALID_JSON_SCHEMA_TYPES.has(ty)) {
        throw new Error(`${path}: unsupported JSON Schema type "${ty}"`);
      }
    } else if (Array.isArray(ty)) {
      if (ty.length === 0) {
        throw new Error(`${path}: "type" array must not be empty`);
      }
      for (const entry of ty) {
        if (typeof entry !== "string") {
          throw new Error(`${path}: "type" array entries must be strings`);
        }
        if (!VALID_JSON_SCHEMA_TYPES.has(entry)) {
          throw new Error(`${path}: unsupported JSON Schema type "${entry}"`);
        }
      }
    } else {
      throw new Error(`${path}: "type" must be a string or array of strings`);
    }
  }

  for (const boundKey of ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"]) {
    if (Object.prototype.hasOwnProperty.call(schema, boundKey)) {
      if (typeof schema[boundKey] !== "number" || !Number.isFinite(schema[boundKey])) {
        throw new Error(`${path}: "${boundKey}" must be a finite number`);
      }
    }
  }

  for (const lenKey of ["minLength", "maxLength", "minItems", "maxItems"]) {
    if (Object.prototype.hasOwnProperty.call(schema, lenKey)) {
      if (
        typeof schema[lenKey] !== "number" ||
        !Number.isInteger(schema[lenKey]) ||
        schema[lenKey] < 0
      ) {
        throw new Error(`${path}: "${lenKey}" must be a non-negative integer`);
      }
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "pattern") && typeof schema.pattern !== "string") {
    throw new Error(`${path}: "pattern" must be a string`);
  }

  if (
    Object.prototype.hasOwnProperty.call(schema, "uniqueItems") &&
    typeof schema.uniqueItems !== "boolean"
  ) {
    throw new Error(`${path}: "uniqueItems" must be a boolean`);
  }

  if (Object.prototype.hasOwnProperty.call(schema, "prefixItems")) {
    if (!Array.isArray(schema.prefixItems)) {
      throw new Error(`${path}: "prefixItems" must be an array`);
    }
    for (let i = 0; i < schema.prefixItems.length; i += 1) {
      assertSchemaSupported(rootSchema, schema.prefixItems[i], `${path}.prefixItems[${i}]`, visitedDefs);
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "items")) {
    if (Array.isArray(schema.items)) {
      throw new Error(`${path}: Draft-07 array-form "items" is unsupported`);
    }
    assertSchemaSupported(rootSchema, schema.items, `${path}.items`, visitedDefs);
  }

  if (Object.prototype.hasOwnProperty.call(schema, "required")) {
    if (!Array.isArray(schema.required) || !schema.required.every((k) => typeof k === "string")) {
      throw new Error(`${path}: "required" must be an array of strings`);
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "properties")) {
    if (!isPlainObject(schema.properties)) {
      throw new Error(`${path}: "properties" must be an object`);
    }
    for (const [key, propSchema] of Object.entries(schema.properties)) {
      assertSchemaSupported(rootSchema, propSchema, `${path}.properties.${key}`, visitedDefs);
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "additionalProperties")) {
    assertSchemaSupported(
      rootSchema,
      schema.additionalProperties,
      `${path}.additionalProperties`,
      visitedDefs,
    );
  }

  for (const combKey of ["allOf", "anyOf", "oneOf"]) {
    if (Object.prototype.hasOwnProperty.call(schema, combKey)) {
      if (!Array.isArray(schema[combKey])) {
        throw new Error(`${path}: "${combKey}" must be an array`);
      }
      for (let i = 0; i < schema[combKey].length; i += 1) {
        assertSchemaSupported(rootSchema, schema[combKey][i], `${path}.${combKey}[${i}]`, visitedDefs);
      }
    }
  }
}

function validateInstance(rootSchema, schema, instance, path) {
  if (typeof schema === "boolean") {
    return schema
      ? { ok: true, errors: [] }
      : { ok: false, errors: [`${path}: rejected by boolean schema false`] };
  }

  const errors = [];

  // 1. $ref (evaluated conjunctively with all sibling keywords in Draft 2020-12)
  if (Object.prototype.hasOwnProperty.call(schema, "$ref")) {
    const defName = schema.$ref.slice("#/$defs/".length);
    const refResult = validateInstance(rootSchema, rootSchema.$defs[defName], instance, path);
    if (!refResult.ok) {
      errors.push(...refResult.errors);
    }
  }

  // 2. const
  if (Object.prototype.hasOwnProperty.call(schema, "const")) {
    if (!deepEqual(instance, schema.const)) {
      errors.push(`${path}: value does not equal const ${JSON.stringify(schema.const)}`);
    }
  }

  // 3. enum
  if (Object.prototype.hasOwnProperty.call(schema, "enum")) {
    if (!schema.enum.some((candidate) => deepEqual(instance, candidate))) {
      errors.push(`${path}: value ${JSON.stringify(instance)} not in enum`);
    }
  }

  // 4. type (string or array of strings)
  if (Object.prototype.hasOwnProperty.call(schema, "type")) {
    const ty = schema.type;
    const matched =
      typeof ty === "string"
        ? matchesSingleType(ty, instance)
        : ty.some((entry) => matchesSingleType(entry, instance));
    if (!matched) {
      errors.push(`${path}: expected type ${JSON.stringify(ty)}, got ${JSON.stringify(instance)}`);
    }
  }

  // 5. Numeric bounds
  if (typeof instance === "number" && Number.isFinite(instance)) {
    if (typeof schema.minimum === "number" && instance < schema.minimum) {
      errors.push(`${path}: ${instance} < minimum ${schema.minimum}`);
    }
    if (typeof schema.maximum === "number" && instance > schema.maximum) {
      errors.push(`${path}: ${instance} > maximum ${schema.maximum}`);
    }
    if (typeof schema.exclusiveMinimum === "number" && instance <= schema.exclusiveMinimum) {
      errors.push(`${path}: ${instance} <= exclusiveMinimum ${schema.exclusiveMinimum}`);
    }
    if (typeof schema.exclusiveMaximum === "number" && instance >= schema.exclusiveMaximum) {
      errors.push(`${path}: ${instance} >= exclusiveMaximum ${schema.exclusiveMaximum}`);
    }
  }

  // 6. String bounds
  if (typeof instance === "string") {
    const codePointLen = [...instance].length;
    if (typeof schema.minLength === "number" && codePointLen < schema.minLength) {
      errors.push(`${path}: string length ${codePointLen} < minLength ${schema.minLength}`);
    }
    if (typeof schema.maxLength === "number" && codePointLen > schema.maxLength) {
      errors.push(`${path}: string length ${codePointLen} > maxLength ${schema.maxLength}`);
    }
    if (typeof schema.pattern === "string") {
      const re = new RegExp(schema.pattern, "u");
      if (!re.test(instance)) {
        errors.push(`${path}: string does not match pattern ${schema.pattern}`);
      }
    }
  }

  // 7. Array constraints (Draft 2020-12 prefixItems + items)
  if (Array.isArray(instance)) {
    if (typeof schema.minItems === "number" && instance.length < schema.minItems) {
      errors.push(`${path}: array length ${instance.length} < minItems ${schema.minItems}`);
    }
    if (typeof schema.maxItems === "number" && instance.length > schema.maxItems) {
      errors.push(`${path}: array length ${instance.length} > maxItems ${schema.maxItems}`);
    }
    if (schema.uniqueItems === true) {
      for (let i = 0; i < instance.length; i += 1) {
        for (let j = i + 1; j < instance.length; j += 1) {
          if (deepEqual(instance[i], instance[j])) {
            errors.push(`${path}: duplicate array items at [${i}] and [${j}]`);
          }
        }
      }
    }
    let startItemsAt = 0;
    if (Object.prototype.hasOwnProperty.call(schema, "prefixItems")) {
      startItemsAt = schema.prefixItems.length;
      const limit = Math.min(instance.length, schema.prefixItems.length);
      for (let i = 0; i < limit; i += 1) {
        const res = validateInstance(rootSchema, schema.prefixItems[i], instance[i], `${path}[${i}]`);
        if (!res.ok) {
          errors.push(...res.errors);
        }
      }
    }
    if (Object.prototype.hasOwnProperty.call(schema, "items")) {
      for (let i = startItemsAt; i < instance.length; i += 1) {
        const res = validateInstance(rootSchema, schema.items, instance[i], `${path}[${i}]`);
        if (!res.ok) {
          errors.push(...res.errors);
        }
      }
    }
  }

  // 8. Object constraints
  if (isPlainObject(instance)) {
    if (Object.prototype.hasOwnProperty.call(schema, "required")) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(instance, reqKey)) {
          errors.push(`${path}: missing required property "${reqKey}"`);
        }
      }
    }

    const props = Object.prototype.hasOwnProperty.call(schema, "properties")
      ? schema.properties
      : null;
    if (props !== null) {
      for (const [key, propSchema] of Object.entries(props)) {
        if (Object.prototype.hasOwnProperty.call(instance, key)) {
          const res = validateInstance(rootSchema, propSchema, instance[key], `${path}.${key}`);
          if (!res.ok) {
            errors.push(...res.errors);
          }
        }
      }
    }

    if (Object.prototype.hasOwnProperty.call(schema, "additionalProperties")) {
      for (const [key, val] of Object.entries(instance)) {
        const declared = props !== null && Object.prototype.hasOwnProperty.call(props, key);
        if (!declared) {
          const res = validateInstance(
            rootSchema,
            schema.additionalProperties,
            val,
            `${path}.${key}`,
          );
          if (!res.ok) {
            errors.push(...res.errors);
          }
        }
      }
    }
  }

  // 9. Combinators
  if (Object.prototype.hasOwnProperty.call(schema, "allOf")) {
    for (const sub of schema.allOf) {
      const res = validateInstance(rootSchema, sub, instance, path);
      if (!res.ok) {
        errors.push(...res.errors);
      }
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "anyOf")) {
    let anyPass = false;
    for (const sub of schema.anyOf) {
      if (validateInstance(rootSchema, sub, instance, path).ok) {
        anyPass = true;
      }
    }
    if (!anyPass) {
      errors.push(`${path}: value matched 0 branches of anyOf`);
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "oneOf")) {
    let passing = 0;
    for (const sub of schema.oneOf) {
      if (validateInstance(rootSchema, sub, instance, path).ok) {
        passing += 1;
      }
    }
    if (passing !== 1) {
      errors.push(`${path}: expected exactly 1 matching branch of oneOf, got ${passing}`);
    }
  }

  return { ok: errors.length === 0, errors };
}

export function validateAgainstSchema(rootSchema, schema, instance, path = "$") {
  assertSchemaSupported(rootSchema, schema, path, new Set());
  return validateInstance(rootSchema, schema, instance, path);
}

export function validateAgainstDef(rootSchema, defName, instance) {
  return validateAgainstSchema(rootSchema, { $ref: `#/$defs/${defName}` }, instance, defName);
}
