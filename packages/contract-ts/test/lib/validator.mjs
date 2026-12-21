/**
 * Zero-dependency fail-closed JSON Schema Draft 2020-12 subset validator matching
 * the `schemars` v1 keyword surface emitted by `crates/guanxi-contract`.
 *
 * - Validates the entire reachable schema graph up front (`assertSchemaSupported`) so
 *   unsupported keywords, unknown `type` entries, malformed bounds, invalid regex
 *   patterns, or dangling `$ref`s inside omitted optional properties or unmatched
 *   branches always fail closed.
 * - Compiles and caches `RegExp` patterns once per `validateAgainstSchema` call.
 * - Enforces branch-local `$ref` cycle detection and `MAX_VALIDATION_DEPTH = 256`
 *   returning `{ ok: false, errors }` instead of throwing `RangeError`.
 * - Evaluates `$ref` conjunctively alongside sibling structural keywords (`properties`,
 *   `required`, `additionalProperties`, `type`, `allOf`, `anyOf`, `oneOf`, etc.).
 * - Treats boolean schema `true` and annotation-only objects (0 structural keywords) as valid.
 */

export const MAX_VALIDATION_DEPTH = 256;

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
  if (value === null || typeof value !== "object") {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function decodeJsonPointerSegment(segment) {
  if (/~(?![01])/.test(segment)) {
    throw new Error(`Invalid JSON Pointer escape in segment "${segment}"`);
  }
  return segment.replace(/~1/g, "/").replace(/~0/g, "~");
}

function resolveDefsRef(rootSchema, refStr, path) {
  if (typeof refStr !== "string" || !refStr.startsWith("#/$defs/")) {
    throw new Error(`${path}: unsupported external or non-$defs $ref "${String(refStr)}"`);
  }
  const rawDefName = refStr.slice("#/$defs/".length);
  if (rawDefName.length === 0 || rawDefName.includes("/")) {
    throw new Error(`${path}: unsupported $ref pointer "${refStr}"`);
  }
  const defName = decodeJsonPointerSegment(rawDefName);
  const defs = rootSchema && rootSchema.$defs;
  if (!isPlainObject(defs) || !Object.prototype.hasOwnProperty.call(defs, defName)) {
    throw new Error(`${path}: dangling $ref to missing $defs/${defName}`);
  }
  return { defName, target: defs[defName] };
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

function compileAndCachePattern(pattern, path, patternCache) {
  if (patternCache.has(pattern)) {
    return patternCache.get(pattern);
  }
  let re;
  try {
    re = new RegExp(pattern, "u");
  } catch (err) {
    throw new Error(`${path}: invalid regex pattern "${pattern}": ${err.message}`);
  }
  patternCache.set(pattern, re);
  return re;
}

export function assertSchemaSupported(
  rootSchema,
  schema,
  path = "$",
  visitedDefs = new Set(),
  patternCache = new Map(),
) {
  if (typeof schema === "boolean") {
    return patternCache;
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
    const { defName, target } = resolveDefsRef(rootSchema, schema.$ref, path);
    if (!visitedDefs.has(defName)) {
      visitedDefs.add(defName);
      assertSchemaSupported(rootSchema, target, `#/$defs/${defName}`, visitedDefs, patternCache);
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

  if (Object.prototype.hasOwnProperty.call(schema, "pattern")) {
    if (typeof schema.pattern !== "string") {
      throw new Error(`${path}: "pattern" must be a string`);
    }
    compileAndCachePattern(schema.pattern, path, patternCache);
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
      assertSchemaSupported(
        rootSchema,
        schema.prefixItems[i],
        `${path}.prefixItems[${i}]`,
        visitedDefs,
        patternCache,
      );
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "items")) {
    if (Array.isArray(schema.items)) {
      throw new Error(`${path}: Draft-07 array-form "items" is unsupported`);
    }
    assertSchemaSupported(rootSchema, schema.items, `${path}.items`, visitedDefs, patternCache);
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
      assertSchemaSupported(
        rootSchema,
        propSchema,
        `${path}.properties.${key}`,
        visitedDefs,
        patternCache,
      );
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "additionalProperties")) {
    assertSchemaSupported(
      rootSchema,
      schema.additionalProperties,
      `${path}.additionalProperties`,
      visitedDefs,
      patternCache,
    );
  }

  for (const combKey of ["allOf", "anyOf", "oneOf"]) {
    if (Object.prototype.hasOwnProperty.call(schema, combKey)) {
      if (!Array.isArray(schema[combKey])) {
        throw new Error(`${path}: "${combKey}" must be an array`);
      }
      for (let i = 0; i < schema[combKey].length; i += 1) {
        assertSchemaSupported(
          rootSchema,
          schema[combKey][i],
          `${path}.${combKey}[${i}]`,
          visitedDefs,
          patternCache,
        );
      }
    }
  }

  return patternCache;
}

function isPrimitive(value) {
  return (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number" ||
    typeof value === "string"
  );
}

function findUniqueItemErrors(instance, path) {
  const errors = [];
  const seenPrimitives = new Map();
  const seenComplex = [];

  for (let i = 0; i < instance.length; i += 1) {
    const item = instance[i];
    if (isPrimitive(item)) {
      if (seenPrimitives.has(item)) {
        errors.push(`${path}: duplicate array item at [${i}] (matches [${seenPrimitives.get(item)}])`);
      } else {
        seenPrimitives.set(item, i);
      }
    } else {
      let dupOf = -1;
      for (const prev of seenComplex) {
        if (deepEqual(prev.value, item)) {
          dupOf = prev.index;
          break;
        }
      }
      if (dupOf !== -1) {
        errors.push(`${path}: duplicate array item at [${i}] (matches [${dupOf}])`);
      } else {
        seenComplex.push({ index: i, value: item });
      }
    }
  }
  return errors;
}

function validateInstance(rootSchema, schema, instance, path, activeRefs, patternCache, depth) {
  if (depth > MAX_VALIDATION_DEPTH) {
    return {
      ok: false,
      errors: [`${path}: validation depth ${depth} exceeds MAX_VALIDATION_DEPTH (${MAX_VALIDATION_DEPTH})`],
    };
  }

  if (typeof schema === "boolean") {
    return schema
      ? { ok: true, errors: [] }
      : { ok: false, errors: [`${path}: rejected by boolean schema false`] };
  }

  const errors = [];

  // 1. $ref (evaluated conjunctively with all sibling keywords in Draft 2020-12)
  //    Branch-local cycle guard removes (defName, instance) on exit so diamond $ref
  //    and anyOf/oneOf branches never false-positive.
  if (Object.prototype.hasOwnProperty.call(schema, "$ref")) {
    const { defName, target } = resolveDefsRef(rootSchema, schema.$ref, path);
    let seenForDef = activeRefs.get(defName);
    if (seenForDef && seenForDef.has(instance)) {
      errors.push(`${path}: cyclic $ref to #/$defs/${defName} detected`);
    } else {
      if (!seenForDef) {
        seenForDef = new Set();
        activeRefs.set(defName, seenForDef);
      }
      seenForDef.add(instance);
      try {
        const refResult = validateInstance(
          rootSchema,
          target,
          instance,
          path,
          activeRefs,
          patternCache,
          depth + 1,
        );
        if (!refResult.ok) {
          errors.push(...refResult.errors);
        }
      } finally {
        seenForDef.delete(instance);
        if (seenForDef.size === 0) {
          activeRefs.delete(defName);
        }
      }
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

  // 6. String bounds (reuses precompiled RegExp from patternCache)
  if (typeof instance === "string") {
    const codePointLen = [...instance].length;
    if (typeof schema.minLength === "number" && codePointLen < schema.minLength) {
      errors.push(`${path}: string length ${codePointLen} < minLength ${schema.minLength}`);
    }
    if (typeof schema.maxLength === "number" && codePointLen > schema.maxLength) {
      errors.push(`${path}: string length ${codePointLen} > maxLength ${schema.maxLength}`);
    }
    if (typeof schema.pattern === "string") {
      const re = compileAndCachePattern(schema.pattern, path, patternCache);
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
      errors.push(...findUniqueItemErrors(instance, path));
    }
    let startItemsAt = 0;
    if (Object.prototype.hasOwnProperty.call(schema, "prefixItems")) {
      startItemsAt = schema.prefixItems.length;
      const limit = Math.min(instance.length, schema.prefixItems.length);
      for (let i = 0; i < limit; i += 1) {
        const res = validateInstance(
          rootSchema,
          schema.prefixItems[i],
          instance[i],
          `${path}[${i}]`,
          activeRefs,
          patternCache,
          depth + 1,
        );
        if (!res.ok) {
          errors.push(...res.errors);
        }
      }
    }
    if (Object.prototype.hasOwnProperty.call(schema, "items")) {
      for (let i = startItemsAt; i < instance.length; i += 1) {
        const res = validateInstance(
          rootSchema,
          schema.items,
          instance[i],
          `${path}[${i}]`,
          activeRefs,
          patternCache,
          depth + 1,
        );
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
          const res = validateInstance(
            rootSchema,
            propSchema,
            instance[key],
            `${path}.${key}`,
            activeRefs,
            patternCache,
            depth + 1,
          );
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
            activeRefs,
            patternCache,
            depth + 1,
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
      const res = validateInstance(
        rootSchema,
        sub,
        instance,
        path,
        activeRefs,
        patternCache,
        depth + 1,
      );
      if (!res.ok) {
        errors.push(...res.errors);
      }
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "anyOf")) {
    let anyPass = false;
    const limitErrors = [];
    for (const sub of schema.anyOf) {
      const res = validateInstance(
        rootSchema,
        sub,
        instance,
        path,
        activeRefs,
        patternCache,
        depth + 1,
      );
      if (res.ok) {
        anyPass = true;
      } else {
        for (const err of res.errors) {
          if (err.includes("MAX_VALIDATION_DEPTH") || err.includes("cyclic $ref")) {
            limitErrors.push(err);
          }
        }
      }
    }
    if (!anyPass) {
      errors.push(`${path}: value matched 0 branches of anyOf`);
      errors.push(...new Set(limitErrors));
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "oneOf")) {
    let passing = 0;
    const limitErrors = [];
    for (const sub of schema.oneOf) {
      const res = validateInstance(
        rootSchema,
        sub,
        instance,
        path,
        activeRefs,
        patternCache,
        depth + 1,
      );
      if (res.ok) {
        passing += 1;
      } else {
        for (const err of res.errors) {
          if (err.includes("MAX_VALIDATION_DEPTH") || err.includes("cyclic $ref")) {
            limitErrors.push(err);
          }
        }
      }
    }
    if (passing !== 1) {
      errors.push(`${path}: expected exactly 1 matching branch of oneOf, got ${passing}`);
      if (passing === 0) {
        errors.push(...new Set(limitErrors));
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

export function validateAgainstSchema(rootSchema, schema, instance, path = "$") {
  const patternCache = new Map();
  assertSchemaSupported(rootSchema, schema, path, new Set(), patternCache);
  return validateInstance(rootSchema, schema, instance, path, new Map(), patternCache, 0);
}

export function validateAgainstDef(rootSchema, defName, instance) {
  const encodedDefName = defName.replace(/~/g, "~0").replace(/\//g, "~1");
  return validateAgainstSchema(rootSchema, { $ref: `#/$defs/${encodedDefName}` }, instance, defName);
}
