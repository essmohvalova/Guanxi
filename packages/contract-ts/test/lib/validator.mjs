/**
 * Zero-dependency fail-closed JSON Schema Draft 2020-12 subset validator matching
 * the `schemars` v1 keyword surface emitted by `crates/guanxi-contract`.
 *
 * - Evaluates `$ref` conjunctively alongside sibling structural keywords (`properties`,
 *   `required`, `additionalProperties`, `type`, `allOf`, `anyOf`, `oneOf`, etc.).
 * - Treats boolean schema `true` and annotation-only objects (0 structural keywords) as valid.
 * - Throws an Error (fail-closed) on any unsupported keyword or dangling/external `$ref`.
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

export function validateAgainstSchema(rootSchema, schema, instance, path = "$") {
  if (typeof schema === "boolean") {
    return schema
      ? { ok: true, errors: [] }
      : { ok: false, errors: [`${path}: rejected by boolean schema false`] };
  }

  if (!isPlainObject(schema)) {
    throw new Error(`${path}: invalid JSON Schema node (expected boolean or object)`);
  }

  for (const key of Object.keys(schema)) {
    if (!ANNOTATION_KEYS.has(key) && !STRUCTURAL_KEYS.has(key)) {
      throw new Error(`${path}: unsupported JSON Schema keyword "${key}" (fail-closed)`);
    }
  }

  const errors = [];

  // 1. $ref (evaluated conjunctively with all sibling keywords in Draft 2020-12)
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
    const refResult = validateAgainstSchema(rootSchema, defs[defName], instance, path);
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
    if (!Array.isArray(schema.enum)) {
      throw new Error(`${path}: "enum" must be an array`);
    }
    if (!schema.enum.some((candidate) => deepEqual(instance, candidate))) {
      errors.push(`${path}: value ${JSON.stringify(instance)} not in enum`);
    }
  }

  // 4. type (string or array of strings)
  if (Object.prototype.hasOwnProperty.call(schema, "type")) {
    const ty = schema.type;
    let matched = false;
    if (typeof ty === "string") {
      matched = matchesSingleType(ty, instance);
    } else if (Array.isArray(ty)) {
      matched = ty.some((entry) => {
        if (typeof entry !== "string") {
          throw new Error(`${path}: "type" array entries must be strings`);
        }
        return matchesSingleType(entry, instance);
      });
    } else {
      throw new Error(`${path}: "type" must be a string or array of strings`);
    }
    if (!matched) {
      errors.push(`${path}: expected type ${JSON.stringify(ty)}, got ${JSON.stringify(instance)}`);
    }
  }

  // 5. Numeric bounds (strictly validate schema keyword types even for non-number instances)
  for (const boundKey of ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"]) {
    if (Object.prototype.hasOwnProperty.call(schema, boundKey)) {
      if (typeof schema[boundKey] !== "number" || !Number.isFinite(schema[boundKey])) {
        throw new Error(`${path}: "${boundKey}" must be a finite number`);
      }
    }
  }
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
  for (const lenKey of ["minLength", "maxLength"]) {
    if (Object.prototype.hasOwnProperty.call(schema, lenKey)) {
      if (typeof schema[lenKey] !== "number" || !Number.isInteger(schema[lenKey]) || schema[lenKey] < 0) {
        throw new Error(`${path}: "${lenKey}" must be a non-negative integer`);
      }
    }
  }
  if (Object.prototype.hasOwnProperty.call(schema, "pattern") && typeof schema.pattern !== "string") {
    throw new Error(`${path}: "pattern" must be a string`);
  }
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
  for (const arrKey of ["minItems", "maxItems"]) {
    if (Object.prototype.hasOwnProperty.call(schema, arrKey)) {
      if (typeof schema[arrKey] !== "number" || !Number.isInteger(schema[arrKey]) || schema[arrKey] < 0) {
        throw new Error(`${path}: "${arrKey}" must be a non-negative integer`);
      }
    }
  }
  if (Object.prototype.hasOwnProperty.call(schema, "uniqueItems") && typeof schema.uniqueItems !== "boolean") {
    throw new Error(`${path}: "uniqueItems" must be a boolean`);
  }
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
      if (!Array.isArray(schema.prefixItems)) {
        throw new Error(`${path}: "prefixItems" must be an array`);
      }
      startItemsAt = schema.prefixItems.length;
      const limit = Math.min(instance.length, schema.prefixItems.length);
      for (let i = 0; i < limit; i += 1) {
        const res = validateAgainstSchema(
          rootSchema,
          schema.prefixItems[i],
          instance[i],
          `${path}[${i}]`,
        );
        if (!res.ok) {
          errors.push(...res.errors);
        }
      }
    }
    if (Object.prototype.hasOwnProperty.call(schema, "items")) {
      if (Array.isArray(schema.items)) {
        throw new Error(`${path}: Draft-07 array-form "items" is unsupported`);
      }
      for (let i = startItemsAt; i < instance.length; i += 1) {
        const res = validateAgainstSchema(rootSchema, schema.items, instance[i], `${path}[${i}]`);
        if (!res.ok) {
          errors.push(...res.errors);
        }
      }
    }
  }

  // 8. Object constraints
  if (isPlainObject(instance)) {
    if (Object.prototype.hasOwnProperty.call(schema, "required")) {
      if (!Array.isArray(schema.required)) {
        throw new Error(`${path}: "required" must be an array`);
      }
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
      if (!isPlainObject(props)) {
        throw new Error(`${path}: "properties" must be an object`);
      }
      for (const [key, propSchema] of Object.entries(props)) {
        if (Object.prototype.hasOwnProperty.call(instance, key)) {
          const res = validateAgainstSchema(rootSchema, propSchema, instance[key], `${path}.${key}`);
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
          const res = validateAgainstSchema(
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
    if (!Array.isArray(schema.allOf)) {
      throw new Error(`${path}: "allOf" must be an array`);
    }
    for (let i = 0; i < schema.allOf.length; i += 1) {
      const res = validateAgainstSchema(rootSchema, schema.allOf[i], instance, path);
      if (!res.ok) {
        errors.push(...res.errors);
      }
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "anyOf")) {
    if (!Array.isArray(schema.anyOf)) {
      throw new Error(`${path}: "anyOf" must be an array`);
    }
    // Evaluate every branch without short-circuiting so unsupported keywords or dangling $refs in
    // later branches still fail closed even when an earlier branch matches.
    let anyPass = false;
    for (const sub of schema.anyOf) {
      if (validateAgainstSchema(rootSchema, sub, instance, path).ok) {
        anyPass = true;
      }
    }
    if (!anyPass) {
      errors.push(`${path}: value matched 0 branches of anyOf`);
    }
  }

  if (Object.prototype.hasOwnProperty.call(schema, "oneOf")) {
    if (!Array.isArray(schema.oneOf)) {
      throw new Error(`${path}: "oneOf" must be an array`);
    }
    let passing = 0;
    for (const sub of schema.oneOf) {
      if (validateAgainstSchema(rootSchema, sub, instance, path).ok) {
        passing += 1;
      }
    }
    if (passing !== 1) {
      errors.push(`${path}: expected exactly 1 matching branch of oneOf, got ${passing}`);
    }
  }

  return { ok: errors.length === 0, errors };
}

export function validateAgainstDef(rootSchema, defName, instance) {
  return validateAgainstSchema(rootSchema, { $ref: `#/$defs/${defName}` }, instance, defName);
}
