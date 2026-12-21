//! Deterministic JSON Schema -> TypeScript emitter for `generate_contract`.

use std::collections::{BTreeMap, BTreeSet};

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::ts_check::{is_valid_ts_ident, TS_BUILTIN_TYPES, TS_HEADER};

const EXPORTED_CONST_NAMES: &[&str] = &[
    "CONTRACT_VERSION",
    "SCHEMA_NAMESPACE",
    "CONTRACT_PORTS",
    "BANK_CARD_DENY",
];

const JS_TS_RESERVED_KEYWORDS: &[&str] = &[
    "abstract",
    "any",
    "as",
    "asserts",
    "async",
    "await",
    "bigint",
    "boolean",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "declare",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "global",
    "if",
    "implements",
    "import",
    "in",
    "infer",
    "instanceof",
    "interface",
    "intrinsic",
    "is",
    "keyof",
    "let",
    "module",
    "namespace",
    "never",
    "new",
    "null",
    "number",
    "object",
    "out",
    "override",
    "package",
    "private",
    "protected",
    "public",
    "readonly",
    "return",
    "satisfies",
    "static",
    "string",
    "super",
    "switch",
    "symbol",
    "this",
    "throw",
    "true",
    "try",
    "type",
    "typeof",
    "undefined",
    "unique",
    "unknown",
    "var",
    "void",
    "while",
    "with",
    "yield",
];

const PURE_ANNOTATION_KEYS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$comment",
    "$defs",
];

const ANNOTATION_KEYS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "default",
    "format",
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
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$comment",
    "$defs",
];

const STRUCTURAL_KEYS: &[&str] = &[
    "$ref",
    "type",
    "const",
    "enum",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "prefixItems",
    "allOf",
    "anyOf",
    "oneOf",
];

const MAX_TUPLE_UNION_VARIANTS: usize = 16;
const MAX_TUPLE_TAIL_EXPANSION: usize = 8;

/// Wrapper serializing `serde_json::Value` with lexicographically sorted object keys at every depth,
/// guaranteeing byte-for-byte determinism even if `serde_json/preserve_order` is ever enabled.
pub(crate) struct CanonicalJson<'a>(pub(crate) &'a Value);

impl Serialize for CanonicalJson<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Number(n) => n.serialize(serializer),
            Value::String(s) => serializer.serialize_str(s),
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&CanonicalJson(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                let sorted: BTreeMap<&str, &Value> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                let mut out = serializer.serialize_map(Some(sorted.len()))?;
                for (k, v) in sorted {
                    out.serialize_entry(k, &CanonicalJson(v))?;
                }
                out.end()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TsExpr {
    Primitive(&'static str),
    Literal(String),
    Ref(String),
    Array(Box<TsExpr>),
    Tuple {
        prefix: Vec<TsExpr>,
        rest: Option<Box<TsExpr>>,
    },
    Record(Box<TsExpr>),
    Object(Vec<TsProp>),
    Union(Vec<TsExpr>),
    Intersection(Vec<TsExpr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TsProp {
    key: String,
    optional: bool,
    description: Option<String>,
    ty: TsExpr,
}

impl TsExpr {
    fn json_value() -> Self {
        Self::Ref("JsonValue".to_owned())
    }

    fn union(items: Vec<TsExpr>) -> Self {
        let mut flat = Vec::new();
        for item in items {
            match item {
                TsExpr::Union(nested) => {
                    for sub in nested {
                        if !flat.contains(&sub) {
                            flat.push(sub);
                        }
                    }
                }
                other => {
                    if !flat.contains(&other) {
                        flat.push(other);
                    }
                }
            }
        }
        match flat.len() {
            0 => TsExpr::Primitive("never"),
            1 => flat
                .into_iter()
                .next()
                .unwrap_or(TsExpr::Primitive("never")),
            _ => TsExpr::Union(flat),
        }
    }

    fn intersection(items: Vec<TsExpr>) -> Self {
        let mut flat = Vec::new();
        for item in items {
            match item {
                TsExpr::Intersection(nested) => {
                    for sub in nested {
                        if !flat.contains(&sub) {
                            flat.push(sub);
                        }
                    }
                }
                other => {
                    if !flat.contains(&other) {
                        flat.push(other);
                    }
                }
            }
        }
        match flat.len() {
            0 => TsExpr::json_value(),
            1 => flat.into_iter().next().unwrap_or_else(TsExpr::json_value),
            _ => TsExpr::Intersection(flat),
        }
    }

    fn render(&self, indent: usize) -> String {
        match self {
            TsExpr::Primitive(s) => (*s).to_owned(),
            TsExpr::Literal(s) => s.clone(),
            TsExpr::Ref(name) => name.clone(),
            TsExpr::Array(inner) => format!("Array<{}>", inner.render(indent)),
            TsExpr::Tuple { prefix, rest } => {
                let mut parts: Vec<String> = prefix.iter().map(|p| p.render(indent)).collect();
                if let Some(rest_ty) = rest {
                    parts.push(format!("...Array<{}>", rest_ty.render(indent)));
                }
                format!("[{}]", parts.join(", "))
            }
            TsExpr::Record(val) => format!("Record<string, {}>", val.render(indent)),
            TsExpr::Object(props) => render_object_props(props, indent),
            TsExpr::Union(branches) => {
                let parts: Vec<String> = branches
                    .iter()
                    .map(|b| match b {
                        TsExpr::Intersection(_) => format!("({})", b.render(indent)),
                        _ => b.render(indent),
                    })
                    .collect();
                parts.join(" | ")
            }
            TsExpr::Intersection(branches) => {
                let parts: Vec<String> = branches
                    .iter()
                    .map(|b| match b {
                        TsExpr::Union(_) => format!("({})", b.render(indent)),
                        _ => b.render(indent),
                    })
                    .collect();
                parts.join(" & ")
            }
        }
    }
}

pub(crate) fn normalize_lf(raw: &str) -> String {
    let lf = raw.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = lf.trim_end_matches('\n');
    let mut out = String::with_capacity(trimmed.len() + 1);
    out.push_str(trimmed);
    out.push('\n');
    out
}

fn sanitize_jsdoc_text(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut cleaned = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        if ch == '\n' {
            cleaned.push('\n');
        } else if ch == '\t' {
            cleaned.push(' ');
        } else if !ch.is_control() {
            cleaned.push(ch);
        }
    }
    // Neutralize any block-comment terminator sequence so JSDoc can never close early.
    cleaned.replace("*/", "*\\/")
}

fn format_jsdoc(description: Option<&str>, indent: usize) -> Option<String> {
    let raw = description?;
    let trimmed = sanitize_jsdoc_text(raw);
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        return None;
    }
    let pad = " ".repeat(indent);
    if !trimmed.contains('\n') {
        return Some(format!("{pad}/** {trimmed} */\n"));
    }
    let mut out = format!("{pad}/**\n");
    for line in trimmed.split('\n') {
        let line = line.trim_end();
        if line.is_empty() {
            out.push_str(&format!("{pad} *\n"));
        } else {
            out.push_str(&format!("{pad} * {line}\n"));
        }
    }
    out.push_str(&format!("{pad} */\n"));
    Some(out)
}

fn is_unconstrained_json_value_schema(schema: &Value) -> Result<bool, String> {
    match schema {
        Value::Bool(true) => Ok(true),
        Value::Object(obj) => {
            validate_schema_object_keys(obj)?;
            Ok(obj
                .keys()
                .all(|k| PURE_ANNOTATION_KEYS.contains(&k.as_str())))
        }
        _ => Ok(false),
    }
}

pub(crate) fn emit_typescript(schema_root: &Value) -> Result<String, String> {
    let root_obj = schema_root
        .as_object()
        .ok_or_else(|| "root JSON Schema must be an object".to_owned())?;
    let defs_obj = root_obj
        .get("$defs")
        .and_then(Value::as_object)
        .ok_or_else(|| "root JSON Schema is missing `$defs` object".to_owned())?;

    let defs: BTreeMap<&str, &Value> = defs_obj.iter().map(|(k, v)| (k.as_str(), v)).collect();

    for &name in defs.keys() {
        if !is_valid_ts_ident(name) {
            return Err(format!(
                "$defs key `{name}` is not a valid TypeScript type identifier"
            ));
        }
        if EXPORTED_CONST_NAMES.contains(&name) {
            return Err(format!(
                "$defs key `{name}` collides with exported runtime constant"
            ));
        }
        if TS_BUILTIN_TYPES.contains(&name) || JS_TS_RESERVED_KEYWORDS.contains(&name) {
            return Err(format!(
                "$defs key `{name}` collides with a TypeScript builtin type or reserved keyword"
            ));
        }
    }

    if let Some(jv_schema) = defs.get("JsonValue") {
        if !is_unconstrained_json_value_schema(jv_schema)? {
            return Err(
                "$defs/JsonValue must be literally `true` or an annotation-only empty object"
                    .to_owned(),
            );
        }
    }

    let mut out = String::new();
    out.push_str(TS_HEADER);
    out.push_str("\n\n");

    // Emit runtime constants read directly from guanxi_contract::* at compile time.
    out.push_str(&format!(
        "export const CONTRACT_VERSION = {} as const;\n",
        json_string_literal(guanxi_contract::CONTRACT_VERSION)?
    ));
    out.push_str(&format!(
        "export const SCHEMA_NAMESPACE = {} as const;\n",
        json_string_literal(guanxi_contract::SCHEMA_NAMESPACE)?
    ));
    out.push_str("export const CONTRACT_PORTS = [\n");
    for port in guanxi_contract::CONTRACT_PORTS {
        out.push_str(&format!("  {},\n", json_string_literal(port)?));
    }
    out.push_str("] as const;\n");
    out.push_str(&format!(
        "export const BANK_CARD_DENY = {} as const;\n",
        json_string_literal(guanxi_contract::BANK_CARD_DENY)?
    ));

    const BUILTIN_JSON_VALUE_DEF: &str =
        "null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue }";

    if !defs.contains_key("JsonValue") {
        out.push_str(&format!(
            "\nexport type JsonValue = {BUILTIN_JSON_VALUE_DEF};\n"
        ));
    }

    for (name, def_schema) in &defs {
        out.push('\n');
        let doc = def_schema
            .as_object()
            .and_then(|o| o.get("description"))
            .and_then(Value::as_str);
        if let Some(jsdoc) = format_jsdoc(doc, 0) {
            out.push_str(&jsdoc);
        }
        // RPC params and results use JsonValue (`{ [key: string]: JsonValue }`). Object type
        // aliases receive an implicit index signature in TypeScript (unlike interfaces,
        // microsoft/TypeScript#15300) without opening every DTO to arbitrary extra keys.
        let expr = compile_schema(def_schema, &defs)?;
        if *name == "JsonValue" && expr == TsExpr::json_value() {
            out.push_str(&format!(
                "export type JsonValue = {BUILTIN_JSON_VALUE_DEF};\n"
            ));
        } else {
            out.push_str(&format!("export type {name} = {};\n", expr.render(0)));
        }
    }

    Ok(normalize_lf(&out))
}

fn validate_schema_object_keys(obj: &serde_json::Map<String, Value>) -> Result<(), String> {
    for key in obj.keys() {
        let k = key.as_str();
        if !ANNOTATION_KEYS.contains(&k) && !STRUCTURAL_KEYS.contains(&k) {
            return Err(format!(
                "unsupported JSON Schema keyword `{k}` (fail-closed)"
            ));
        }
    }
    Ok(())
}

fn literal_matches_json_type(val: &Value, ty: &str) -> bool {
    match ty {
        "null" => val.is_null(),
        "boolean" => val.is_boolean(),
        "string" => val.is_string(),
        "number" => val.as_f64().is_some_and(f64::is_finite),
        "integer" => val.is_i64() || val.is_u64(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        _ => false,
    }
}

fn compile_schema(schema: &Value, defs: &BTreeMap<&str, &Value>) -> Result<TsExpr, String> {
    if let Some(b) = schema.as_bool() {
        return Ok(if b {
            TsExpr::json_value()
        } else {
            TsExpr::Primitive("never")
        });
    }

    let obj = schema
        .as_object()
        .ok_or_else(|| format!("JSON Schema node must be a boolean or object, got: {schema}"))?;
    validate_schema_object_keys(obj)?;

    let mut terms: Vec<TsExpr> = Vec::new();
    let has_ref = obj.contains_key("$ref");

    if let Some(ref_val) = obj.get("$ref") {
        let ref_str = ref_val
            .as_str()
            .ok_or_else(|| format!("`$ref` must be a string, got: {ref_val}"))?;
        let def_name = ref_str.strip_prefix("#/$defs/").ok_or_else(|| {
            format!("unsupported external or non-$defs `$ref`: `{ref_str}` (fail-closed)")
        })?;
        if !defs.contains_key(def_name) {
            return Err(format!("dangling `$ref` to missing `$defs/{def_name}`"));
        }
        terms.push(TsExpr::Ref(def_name.to_owned()));
    }

    let mut literals_to_check: Vec<&Value> = Vec::new();

    if let Some(const_val) = obj.get("const") {
        literals_to_check.push(const_val);
        terms.push(compile_literal(const_val)?);
    }

    if let Some(enum_val) = obj.get("enum") {
        let arr = enum_val
            .as_array()
            .ok_or_else(|| format!("`enum` must be an array, got: {enum_val}"))?;
        let mut literals = Vec::with_capacity(arr.len());
        for item in arr {
            literals_to_check.push(item);
            literals.push(compile_literal(item)?);
        }
        terms.push(TsExpr::union(literals));
    }

    let has_const_or_enum = obj.contains_key("const") || obj.contains_key("enum");
    let has_obj_kw = obj.contains_key("properties")
        || obj.contains_key("required")
        || obj.contains_key("additionalProperties");
    let has_arr_kw = obj.contains_key("items") || obj.contains_key("prefixItems");

    if let Some(ty_val) = obj.get("type") {
        let types = parse_type_list(ty_val)?;
        for &ty in &types {
            if !matches!(
                ty,
                "null" | "boolean" | "string" | "number" | "integer" | "array" | "object"
            ) {
                return Err(format!("unsupported JSON Schema `type` value `{ty}`"));
            }
        }
        // Fail closed when a literal in `const` or `enum` contradicts `type`.
        for lit in literals_to_check {
            if !types.iter().any(|&ty| literal_matches_json_type(lit, ty)) {
                return Err(format!(
                    "`const`/`enum` literal {lit} does not match declared JSON Schema `type` {types:?}"
                ));
            }
        }
        if !has_const_or_enum || has_obj_kw || has_arr_kw {
            let mut branches = Vec::with_capacity(types.len());
            for ty in types {
                let branch = match ty {
                    "null" => TsExpr::Primitive("null"),
                    "boolean" => TsExpr::Primitive("boolean"),
                    "string" => TsExpr::Primitive("string"),
                    "number" | "integer" => TsExpr::Primitive("number"),
                    "array" => compile_array_schema(obj, defs)?,
                    "object" => compile_object_schema(obj, defs)?,
                    _ => return Err(format!("unsupported JSON Schema `type` value `{ty}`")),
                };
                branches.push(branch);
            }
            terms.push(TsExpr::union(branches));
        }
    } else if has_ref {
        // Conjunctive Draft 2020-12 `$ref` + sibling object/array keywords.
        if has_obj_kw {
            terms.push(compile_object_schema(obj, defs)?);
        }
        if has_arr_kw {
            terms.push(compile_array_schema(obj, defs)?);
        }
    } else if has_obj_kw || has_arr_kw {
        return Err(
            "typeless schema with object/array keywords and no `$ref` is unsupported (fail-closed)"
                .to_owned(),
        );
    }

    if let Some(all_of_val) = obj.get("allOf") {
        let arr = all_of_val
            .as_array()
            .ok_or_else(|| format!("`allOf` must be an array, got: {all_of_val}"))?;
        for sub in arr {
            terms.push(compile_schema(sub, defs)?);
        }
    }

    if let Some(any_of_val) = obj.get("anyOf") {
        let arr = any_of_val
            .as_array()
            .ok_or_else(|| format!("`anyOf` must be an array, got: {any_of_val}"))?;
        let mut branches = Vec::with_capacity(arr.len());
        for sub in arr {
            branches.push(compile_schema(sub, defs)?);
        }
        terms.push(TsExpr::union(branches));
    }

    if let Some(one_of_val) = obj.get("oneOf") {
        let arr = one_of_val
            .as_array()
            .ok_or_else(|| format!("`oneOf` must be an array, got: {one_of_val}"))?;
        let mut branches = Vec::with_capacity(arr.len());
        for sub in arr {
            branches.push(compile_schema(sub, defs)?);
        }
        terms.push(TsExpr::union(branches));
    }

    if terms.is_empty() {
        Ok(TsExpr::json_value())
    } else {
        Ok(TsExpr::intersection(terms))
    }
}

fn parse_type_list(ty_val: &Value) -> Result<Vec<&str>, String> {
    match ty_val {
        Value::String(s) => Ok(vec![s.as_str()]),
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err("`type` array must not be empty".to_owned());
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("`type` array entries must be strings, got: {item}"))?;
                out.push(s);
            }
            Ok(out)
        }
        other => Err(format!(
            "`type` must be a string or array of strings, got: {other}"
        )),
    }
}

fn compile_literal(val: &Value) -> Result<TsExpr, String> {
    match val {
        Value::Null => Ok(TsExpr::Primitive("null")),
        Value::Bool(b) => Ok(TsExpr::Literal(
            if *b { "true" } else { "false" }.to_owned(),
        )),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u > guanxi_contract::MAX_SAFE_JS_INT {
                    return Err(format!(
                        "integer literal `{u}` exceeds MAX_SAFE_JS_INT ({})",
                        guanxi_contract::MAX_SAFE_JS_INT
                    ));
                }
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > guanxi_contract::MAX_SAFE_JS_INT {
                    return Err(format!(
                        "integer literal `{i}` exceeds safe JS integer range (±{})",
                        guanxi_contract::MAX_SAFE_JS_INT
                    ));
                }
            } else {
                let Some(f) = n.as_f64() else {
                    return Err(format!("non-finite numeric literal `{n}` (fail-closed)"));
                };
                if !f.is_finite() {
                    return Err(format!("non-finite numeric literal `{n}` (fail-closed)"));
                }
                if f.fract() == 0.0 && f.abs() > guanxi_contract::MAX_SAFE_JS_INT as f64 {
                    return Err(format!(
                        "float-formatted integer literal `{n}` exceeds safe JS integer range (±{})",
                        guanxi_contract::MAX_SAFE_JS_INT
                    ));
                }
            }
            Ok(TsExpr::Literal(n.to_string()))
        }
        Value::String(s) => Ok(TsExpr::Literal(json_string_literal(s)?)),
        other => Err(format!(
            "unsupported non-primitive `const`/`enum` value (fail-closed): {other}"
        )),
    }
}

fn parse_non_neg_usize(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<usize>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    let n = val
        .as_u64()
        .ok_or_else(|| format!("`{key}` must be a non-negative integer, got: {val}"))?;
    let u = usize::try_from(n)
        .map_err(|_| format!("`{key}` value `{n}` exceeds platform usize range"))?;
    Ok(Some(u))
}

fn compile_array_schema(
    obj: &serde_json::Map<String, Value>,
    defs: &BTreeMap<&str, &Value>,
) -> Result<TsExpr, String> {
    let items = obj.get("items");
    if let Some(items_val) = items {
        if items_val.is_array() {
            return Err(
                "Draft-07 array-form `items` is unsupported; use Draft 2020-12 `prefixItems`"
                    .to_owned(),
            );
        }
    }

    let min_items = parse_non_neg_usize(obj, "minItems")?;
    let max_items = parse_non_neg_usize(obj, "maxItems")?;
    if let (Some(lo), Some(hi)) = (min_items, max_items) {
        if lo > hi {
            return Err(format!(
                "contradictory array bounds: minItems ({lo}) > maxItems ({hi})"
            ));
        }
    }

    if let Some(prefix_val) = obj.get("prefixItems") {
        let arr = prefix_val
            .as_array()
            .ok_or_else(|| format!("`prefixItems` must be an array, got: {prefix_val}"))?;
        let mut prefix = Vec::with_capacity(arr.len());
        for sub in arr {
            prefix.push(compile_schema(sub, defs)?);
        }
        let rest = match items {
            Some(Value::Bool(false)) => None,
            Some(Value::Bool(true)) | None => Some(TsExpr::json_value()),
            Some(sub) => Some(compile_schema(sub, defs)?),
        };

        let k = prefix.len();
        let min_len = min_items.unwrap_or(0);
        let effective_max = match (&rest, max_items) {
            (None, None) => Some(k),
            (None, Some(hi)) => Some(hi.min(k)),
            (Some(_), hi) => hi,
        };

        if let Some(hi) = effective_max {
            if min_len > hi {
                return Err(format!(
                    "unsatisfiable `prefixItems` bounds: minItems ({min_len}) exceeds maximum allowed length ({hi})"
                ));
            }
            let variant_count = (hi - min_len).saturating_add(1);
            if variant_count > MAX_TUPLE_UNION_VARIANTS
                || hi.saturating_sub(k) > MAX_TUPLE_TAIL_EXPANSION
            {
                return Err(format!(
                    "unsupported `prefixItems` bounded length range {min_len}..={hi} (exceeds tuple expansion limit)"
                ));
            }
            let mut variants = Vec::with_capacity(variant_count);
            for len in min_len..=hi {
                let mut elems = Vec::with_capacity(len);
                for item in prefix.iter().take(len.min(k)) {
                    elems.push(item.clone());
                }
                if len > k {
                    let rest_ty = rest.as_ref().ok_or_else(|| {
                        "internal error: rest type missing for len > k".to_owned()
                    })?;
                    for _ in k..len {
                        elems.push(rest_ty.clone());
                    }
                }
                variants.push(TsExpr::Tuple {
                    prefix: elems,
                    rest: None,
                });
            }
            return Ok(TsExpr::union(variants));
        }

        // Unbounded open tuple (`rest` is Some, `maxItems` is None).
        let rest_ty = rest.ok_or_else(|| {
            "internal error: rest type missing for unbounded open tuple".to_owned()
        })?;
        if min_len <= k {
            let variant_count = (k - min_len).saturating_add(1);
            if variant_count > MAX_TUPLE_UNION_VARIANTS {
                return Err(format!(
                    "unsupported `prefixItems` open tuple range {min_len}..={k}+ (exceeds tuple expansion limit)"
                ));
            }
            let mut variants = Vec::with_capacity(variant_count);
            for len in min_len..k {
                variants.push(TsExpr::Tuple {
                    prefix: prefix[..len].to_vec(),
                    rest: None,
                });
            }
            if k == 0 {
                variants.push(TsExpr::Array(Box::new(rest_ty)));
            } else {
                variants.push(TsExpr::Tuple {
                    prefix,
                    rest: Some(Box::new(rest_ty)),
                });
            }
            return Ok(TsExpr::union(variants));
        }

        let extra_required = min_len - k;
        if extra_required > MAX_TUPLE_TAIL_EXPANSION {
            return Err(format!(
                "unsupported `prefixItems` with minItems ({min_len}) > prefixItems.len() ({k}) exceeding tail expansion limit"
            ));
        }
        for _ in 0..extra_required {
            prefix.push(rest_ty.clone());
        }
        return Ok(TsExpr::Tuple {
            prefix,
            rest: Some(Box::new(rest_ty)),
        });
    }

    match items {
        None | Some(Value::Bool(true)) => Ok(TsExpr::Array(Box::new(TsExpr::json_value()))),
        Some(Value::Bool(false)) => {
            if min_items.unwrap_or(0) > 0 {
                return Err(format!(
                    "unsatisfiable array bounds: items=false with minItems ({})",
                    min_items.unwrap_or(0)
                ));
            }
            Ok(TsExpr::Tuple {
                prefix: Vec::new(),
                rest: None,
            })
        }
        Some(sub) => Ok(TsExpr::Array(Box::new(compile_schema(sub, defs)?))),
    }
}

/// Conservatively verifies whether a declared property type is assignable to an
/// `additionalProperties` index-signature value type in TypeScript (`strict: true`).
fn is_ts_expr_provably_assignable(source: &TsExpr, target: &TsExpr) -> bool {
    if source == target {
        return true;
    }
    if matches!(source, TsExpr::Primitive("never")) {
        return true;
    }
    if let TsExpr::Union(src_branches) = source {
        return !src_branches.is_empty()
            && src_branches
                .iter()
                .all(|branch| is_ts_expr_provably_assignable(branch, target));
    }
    if let TsExpr::Union(dst_branches) = target {
        return dst_branches
            .iter()
            .any(|branch| is_ts_expr_provably_assignable(source, branch));
    }
    if matches!(target, TsExpr::Ref(name) if name == "JsonValue") {
        return is_provably_json_value(source);
    }
    match (source, target) {
        (TsExpr::Literal(lit), TsExpr::Primitive("string")) => lit.starts_with('"'),
        (TsExpr::Literal(lit), TsExpr::Primitive("boolean")) => lit == "true" || lit == "false",
        (TsExpr::Literal(lit), TsExpr::Primitive("number")) => lit.parse::<f64>().is_ok(),
        (TsExpr::Array(a), TsExpr::Array(b)) => is_ts_expr_provably_assignable(a, b),
        (TsExpr::Record(a), TsExpr::Record(b)) => is_ts_expr_provably_assignable(a, b),
        (TsExpr::Tuple { prefix, rest }, TsExpr::Array(elem)) => {
            prefix
                .iter()
                .all(|p| is_ts_expr_provably_assignable(p, elem))
                && rest
                    .as_deref()
                    .is_none_or(|r| is_ts_expr_provably_assignable(r, elem))
        }
        _ => false,
    }
}

fn is_provably_json_value(expr: &TsExpr) -> bool {
    match expr {
        TsExpr::Primitive("null" | "boolean" | "number" | "string" | "never") => true,
        TsExpr::Primitive(_) => false,
        TsExpr::Literal(_) => true,
        TsExpr::Ref(name) => name == "JsonValue",
        TsExpr::Array(inner) | TsExpr::Record(inner) => is_provably_json_value(inner),
        TsExpr::Tuple { prefix, rest } => {
            prefix.iter().all(is_provably_json_value)
                && rest.as_deref().is_none_or(is_provably_json_value)
        }
        TsExpr::Object(props) => props
            .iter()
            .all(|p| !matches!(p.ty, TsExpr::Primitive("never")) && is_provably_json_value(&p.ty)),
        TsExpr::Union(branches) => branches.iter().all(is_provably_json_value),
        TsExpr::Intersection(_) => false,
    }
}

fn validate_props_compatible_with_additional(
    props: &[TsProp],
    addl_ty: &TsExpr,
) -> Result<(), String> {
    for prop in props {
        if prop.optional {
            return Err(format!(
                "cannot emit object with `additionalProperties` ({}) alongside optional property `{}` ({}): TypeScript index signature conflicts with optional property `{}` (fail-closed)",
                addl_ty.render(0),
                prop.key,
                prop.ty.render(0),
                prop.key,
            ));
        }
        if !is_ts_expr_provably_assignable(&prop.ty, addl_ty) {
            return Err(format!(
                "cannot emit object with `additionalProperties` ({}) alongside incompatible property `{}` ({}): TypeScript index signature would constrain declared property `{}` (fail-closed)",
                addl_ty.render(0),
                prop.key,
                prop.ty.render(0),
                prop.key,
            ));
        }
    }
    Ok(())
}

fn compile_object_schema(
    obj: &serde_json::Map<String, Value>,
    defs: &BTreeMap<&str, &Value>,
) -> Result<TsExpr, String> {
    let mut required_set: BTreeSet<&str> = BTreeSet::new();
    if let Some(req_val) = obj.get("required") {
        let arr = req_val
            .as_array()
            .ok_or_else(|| format!("`required` must be an array, got: {req_val}"))?;
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| format!("`required` entries must be strings, got: {item}"))?;
            required_set.insert(s);
        }
    }

    let mut props_map: BTreeMap<&str, &Value> = BTreeMap::new();
    if let Some(props_val) = obj.get("properties") {
        let map = props_val
            .as_object()
            .ok_or_else(|| format!("`properties` must be an object, got: {props_val}"))?;
        for (k, v) in map {
            props_map.insert(k.as_str(), v);
        }
    }

    let addl = obj.get("additionalProperties");

    let mut compiled_props: BTreeMap<&str, TsProp> = BTreeMap::new();
    for (k, prop_schema) in &props_map {
        let description = prop_schema
            .as_object()
            .and_then(|o| o.get("description"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        compiled_props.insert(
            k,
            TsProp {
                key: (*k).to_owned(),
                optional: !required_set.contains(k),
                description,
                ty: compile_schema(prop_schema, defs)?,
            },
        );
    }

    for &req_key in &required_set {
        if !compiled_props.contains_key(req_key) {
            let ty = match addl {
                Some(Value::Bool(false)) => TsExpr::Primitive("never"),
                Some(Value::Bool(true)) | None => TsExpr::json_value(),
                Some(sub) => compile_schema(sub, defs)?,
            };
            compiled_props.insert(
                req_key,
                TsProp {
                    key: req_key.to_owned(),
                    optional: false,
                    description: None,
                    ty,
                },
            );
        }
    }

    let props: Vec<TsProp> = compiled_props.into_values().collect();

    match (props.is_empty(), addl) {
        (true, None) | (true, Some(Value::Bool(true))) => {
            Ok(TsExpr::Record(Box::new(TsExpr::json_value())))
        }
        (true, Some(Value::Bool(false))) => {
            Ok(TsExpr::Record(Box::new(TsExpr::Primitive("never"))))
        }
        (true, Some(sub)) => Ok(TsExpr::Record(Box::new(compile_schema(sub, defs)?))),
        (false, None) | (false, Some(Value::Bool(false))) => Ok(TsExpr::Object(props)),
        (false, Some(Value::Bool(true))) => {
            let addl_ty = TsExpr::json_value();
            validate_props_compatible_with_additional(&props, &addl_ty)?;
            Ok(TsExpr::intersection(vec![
                TsExpr::Object(props),
                TsExpr::Record(Box::new(addl_ty)),
            ]))
        }
        (false, Some(sub)) => {
            let addl_ty = compile_schema(sub, defs)?;
            validate_props_compatible_with_additional(&props, &addl_ty)?;
            Ok(TsExpr::intersection(vec![
                TsExpr::Object(props),
                TsExpr::Record(Box::new(addl_ty)),
            ]))
        }
    }
}

fn render_object_props(props: &[TsProp], indent: usize) -> String {
    if props.is_empty() {
        return "Record<string, never>".to_owned();
    }
    let inner_indent = " ".repeat(indent + 2);
    let closing_indent = " ".repeat(indent);
    let mut out = String::from("{\n");
    for prop in props {
        if let Some(jsdoc) = format_jsdoc(prop.description.as_deref(), indent + 2) {
            out.push_str(&jsdoc);
        }
        let rendered_key = format_ts_property_key(&prop.key);
        let opt = if prop.optional { "?" } else { "" };
        out.push_str(&format!(
            "{inner_indent}{rendered_key}{opt}: {};\n",
            prop.ty.render(indent + 2)
        ));
    }
    out.push_str(&format!("{closing_indent}}}"));
    out
}

fn format_ts_property_key(key: &str) -> String {
    if is_valid_ts_ident(key) {
        key.to_owned()
    } else {
        serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned())
    }
}

fn json_string_literal(s: &str) -> Result<String, String> {
    serde_json::to_string(s).map_err(|e| format!("failed to quote string literal: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ts_check::verify_emitted_ts;
    use serde_json::json;

    #[test]
    fn emitter_fails_closed_on_unsupported_keywords_bad_refs_collisions_and_mismatches() {
        let unsupported_schemas = [
            (
                "not",
                json!({ "$defs": { "Bad": { "not": { "type": "string" } } } }),
            ),
            (
                "patternProperties",
                json!({ "$defs": { "Bad": { "type": "object", "patternProperties": { "^x-": { "type": "string" } } } } }),
            ),
            (
                "if/then",
                json!({ "$defs": { "Bad": { "if": { "type": "string" }, "then": { "minLength": 1 } } } }),
            ),
            (
                "dangling $ref",
                json!({ "$defs": { "Bad": { "$ref": "#/$defs/DoesNotExist" } } }),
            ),
            (
                "external $ref",
                json!({ "$defs": { "Bad": { "$ref": "https://example.com/schema.json" } } }),
            ),
            (
                "dependentSchemas",
                json!({ "$defs": { "Bad": { "type": "object", "dependentSchemas": {} } } }),
            ),
            (
                "unevaluatedProperties",
                json!({ "$defs": { "Bad": { "type": "object", "unevaluatedProperties": false } } }),
            ),
            (
                "invalid type alongside const",
                json!({ "$defs": { "Bad": { "type": "bogus", "const": "L0" } } }),
            ),
            (
                "type/const mismatch",
                json!({ "$defs": { "Bad": { "type": "string", "const": 42 } } }),
            ),
            (
                "type/enum mismatch",
                json!({ "$defs": { "Bad": { "type": "string", "enum": ["ok", 42] } } }),
            ),
            (
                "integer/float const mismatch",
                json!({ "$defs": { "Bad": { "type": "integer", "const": 1.5 } } }),
            ),
            (
                "typeless object without $ref",
                json!({ "$defs": { "Bad": { "properties": { "a": { "type": "string" } } } } }),
            ),
            (
                "typeless array without $ref",
                json!({ "$defs": { "Bad": { "items": { "type": "string" } } } }),
            ),
            (
                "unsafe integer const > MAX_SAFE_JS_INT",
                json!({ "$defs": { "Bad": { "type": "integer", "const": 9_007_199_254_740_993_u64 } } }),
            ),
            (
                "unsafe negative integer enum",
                json!({ "$defs": { "Bad": { "type": "integer", "enum": [-9_007_199_254_740_993_i64] } } }),
            ),
            (
                "unsafe float-formatted integer const",
                serde_json::from_str(
                    r#"{ "$defs": { "Bad": { "type": "number", "const": 9007199254740993.0 } } }"#,
                )
                .unwrap(),
            ),
            (
                "collision with TS builtin type",
                json!({ "$defs": { "Record": { "type": "string" } } }),
            ),
            (
                "collision with reserved keyword class",
                json!({ "$defs": { "class": { "type": "string" } } }),
            ),
            (
                "collision with reserved keyword type",
                json!({ "$defs": { "type": { "type": "string" } } }),
            ),
            (
                "collision with reserved keyword default",
                json!({ "$defs": { "default": { "type": "string" } } }),
            ),
            (
                "non-empty JsonValue schema",
                json!({ "$defs": { "JsonValue": { "type": "string" } } }),
            ),
            (
                "boolean false JsonValue schema",
                json!({ "$defs": { "JsonValue": false } }),
            ),
            (
                "constrained JsonValue schema",
                json!({ "$defs": { "JsonValue": { "minLength": 1 } } }),
            ),
            (
                "self-referential JsonValue schema",
                json!({ "$defs": { "JsonValue": { "$ref": "#/$defs/JsonValue" } } }),
            ),
        ];

        for (label, schema) in unsupported_schemas {
            let res = emit_typescript(&schema);
            assert!(
                res.is_err(),
                "expected fail-closed error for `{label}`, got: {res:?}"
            );
        }
    }

    #[test]
    fn emitter_handles_conjunctive_ref_and_sanitized_jsdoc() {
        let schema = json!({
            "$defs": {
                "Foo": {
                    "description": "Base type with */ close attempt\n\nSecond paragraph.",
                    "type": "object",
                    "properties": {
                        "id": { "description": "Unique id */ safe", "type": "string" }
                    },
                    "required": ["id"]
                },
                "TaggedFoo": {
                    "$ref": "#/$defs/Foo",
                    "properties": {
                        "tag": { "type": "string", "const": "bar" }
                    },
                    "required": ["tag"]
                }
            }
        });

        let ts = emit_typescript(&schema).expect("conjunctive $ref + siblings must succeed");
        verify_emitted_ts(&ts).expect("emitted TS must pass static self-check");
        assert!(
            ts.contains("/**\n * Base type with *\\/ close attempt\n *\n * Second paragraph.\n */")
        );
        assert!(ts.contains("  /** Unique id *\\/ safe */\n  id: string;"));
        assert!(
            ts.contains("export type TaggedFoo = Foo & {\n  tag: \"bar\";\n};"),
            "expected conjunctive intersection for $ref + sibling properties, got:\n{ts}"
        );
    }

    #[test]
    fn emitter_prioritizes_const_and_enum_over_type_and_handles_tuples_arrays_booleans() {
        let schema = json!({
            "$defs": {
                "LiteralConst": { "type": "string", "const": "L0" },
                "LiteralEnum": { "type": "string", "enum": ["L0", "L1"] },
                "SafeIntEnum": { "type": "integer", "enum": [1, 2, 9_007_199_254_740_991_u64] },
                "AnnotationOnlyValue": { "description": "arbitrary JSON", "default": null },
                "BoolTrue": true,
                "BoolFalse": false,
                "NullableArray": { "type": ["array", "null"], "items": { "type": "string" } },
                "NullableObject": {
                    "type": ["object", "null"],
                    "properties": { "a-b": { "type": "integer" } },
                    "required": ["a-b"]
                },
                "ClosedEmptyObj": { "type": "object", "properties": {}, "additionalProperties": false },
                "FixedTuple": {
                    "type": "array",
                    "prefixItems": [{ "type": "string" }, { "type": "integer" }],
                    "items": false,
                    "minItems": 2
                },
                "OptionalPrefixTuple": {
                    "type": "array",
                    "prefixItems": [{ "type": "string" }, { "type": "integer" }],
                    "items": false
                },
                "OpenTuple": {
                    "type": "array",
                    "prefixItems": [{ "type": "string" }],
                    "items": { "type": "boolean" },
                    "minItems": 1
                },
                "OpenTupleOptionalPrefix": {
                    "type": "array",
                    "prefixItems": [{ "type": "string" }],
                    "items": { "type": "boolean" }
                },
                "BoundedOpenTuple": {
                    "type": "array",
                    "prefixItems": [{ "type": "string" }],
                    "items": { "type": "boolean" },
                    "minItems": 1,
                    "maxItems": 2
                },
                "CompatiblePropsPlusMap": {
                    "type": "object",
                    "properties": { "id": { "type": "integer" } },
                    "required": ["id"],
                    "additionalProperties": { "type": "number" }
                },
                "PlainStringMap": {
                    "type": "object",
                    "additionalProperties": { "type": "string" }
                }
            }
        });

        let ts = emit_typescript(&schema).expect("synthetic schema must emit cleanly");
        verify_emitted_ts(&ts).expect("synthetic TS must pass self-check");

        assert!(ts.contains("export type LiteralConst = \"L0\";"), "{ts}");
        assert!(!ts.contains("string & \"L0\""), "{ts}");
        assert!(
            ts.contains("export type LiteralEnum = \"L0\" | \"L1\";"),
            "{ts}"
        );
        assert!(
            ts.contains("export type SafeIntEnum = 1 | 2 | 9007199254740991;"),
            "{ts}"
        );
        assert!(
            ts.contains("export type AnnotationOnlyValue = JsonValue;"),
            "{ts}"
        );
        assert!(ts.contains("export type BoolTrue = JsonValue;"), "{ts}");
        assert!(ts.contains("export type BoolFalse = never;"), "{ts}");
        assert!(
            ts.contains("export type NullableArray = Array<string> | null;"),
            "{ts}"
        );
        assert!(
            ts.contains("export type NullableObject = {\n  \"a-b\": number;\n} | null;"),
            "{ts}"
        );
        assert!(
            ts.contains("export type ClosedEmptyObj = Record<string, never>;"),
            "{ts}"
        );
        assert!(
            ts.contains("export type FixedTuple = [string, number];"),
            "{ts}"
        );
        assert!(
            ts.contains("export type OptionalPrefixTuple = [] | [string] | [string, number];"),
            "{ts}"
        );
        assert!(
            ts.contains("export type OpenTuple = [string, ...Array<boolean>];"),
            "{ts}"
        );
        assert!(
            ts.contains("export type OpenTupleOptionalPrefix = [] | [string, ...Array<boolean>];"),
            "{ts}"
        );
        assert!(
            ts.contains("export type BoundedOpenTuple = [string] | [string, boolean];"),
            "{ts}"
        );
        assert!(
            ts.contains(
                "export type CompatiblePropsPlusMap = {\n  id: number;\n} & Record<string, number>;"
            ),
            "{ts}"
        );
        assert!(
            ts.contains("export type PlainStringMap = Record<string, string>;"),
            "{ts}"
        );
    }

    #[test]
    fn emitter_rejects_incompatible_additional_properties_and_unsatisfiable_prefix_items() {
        let incompatible_map = json!({
            "$defs": {
                "PropsPlusMap": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": { "type": "number" }
                }
            }
        });
        let err = emit_typescript(&incompatible_map)
            .expect_err("incompatible properties + additionalProperties must fail closed");
        assert!(
            err.contains("`id`"),
            "error must name incompatible property `id`, got: {err}"
        );

        let optional_prop_map = json!({
            "$defs": {
                "OptionalPropsPlusMap": {
                    "type": "object",
                    "properties": { "id": { "type": "integer" } },
                    "additionalProperties": { "type": "number" }
                }
            }
        });
        let opt_err = emit_typescript(&optional_prop_map)
            .expect_err("optional property + additionalProperties must fail closed");
        assert!(
            opt_err.contains("`id`"),
            "error must name optional property `id`, got: {opt_err}"
        );

        let bad_tuples = [
            (
                "minItems > prefixItems.len() with items=false",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "prefixItems": [{ "type": "string" }, { "type": "integer" }],
                            "items": false,
                            "minItems": 3
                        }
                    }
                }),
            ),
            (
                "minItems > maxItems",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "prefixItems": [{ "type": "string" }],
                            "items": { "type": "boolean" },
                            "minItems": 3,
                            "maxItems": 2
                        }
                    }
                }),
            ),
            (
                "bounded maxItems exceeding expansion limit",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "prefixItems": [{ "type": "string" }],
                            "items": { "type": "boolean" },
                            "maxItems": 100
                        }
                    }
                }),
            ),
            (
                "open tuple minItems far above prefixItems.len()",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "prefixItems": [{ "type": "string" }],
                            "items": { "type": "boolean" },
                            "minItems": 20
                        }
                    }
                }),
            ),
            (
                "maxItems equal to u64::MAX must return Err without overflow panic",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "prefixItems": [{ "type": "string" }],
                            "items": { "type": "boolean" },
                            "maxItems": u64::MAX
                        }
                    }
                }),
            ),
            (
                "negative minItems",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "prefixItems": [{ "type": "string" }],
                            "minItems": -1
                        }
                    }
                }),
            ),
            (
                "non-integer float maxItems",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "prefixItems": [{ "type": "string" }],
                            "maxItems": 1.5
                        }
                    }
                }),
            ),
            (
                "items=false without prefixItems but minItems > 0",
                json!({
                    "$defs": {
                        "Bad": {
                            "type": "array",
                            "items": false,
                            "minItems": 1
                        }
                    }
                }),
            ),
        ];
        for (label, schema) in bad_tuples {
            let res = emit_typescript(&schema);
            assert!(
                res.is_err(),
                "expected fail-closed error for `{label}`, got: {res:?}"
            );
        }
    }

    #[test]
    fn emitter_avoids_duplicate_json_value_when_already_in_defs() {
        let schema = json!({
            "$defs": {
                "JsonValue": true,
                "Carrier": {
                    "type": "object",
                    "properties": { "payload": {} },
                    "required": ["payload"]
                }
            }
        });

        let ts = emit_typescript(&schema).expect("schema with JsonValue in $defs must emit");
        verify_emitted_ts(&ts).expect("no duplicate JsonValue allowed");
        assert_eq!(ts.matches("export type JsonValue").count(), 1);
    }
}
