"""Zero-dependency fail-closed Draft 2020-12 JSON Schema subset validator (stdlib only).

Matches the `schemars` v1 keyword surface emitted by `crates/guanxi-contract` and mirrors
`packages/contract-ts/test/lib/validator.mjs`.
"""

from __future__ import annotations

import math
import re
from typing import Any

MAX_VALIDATION_DEPTH = 256

ANNOTATION_KEYS = frozenset(
    {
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
    }
)

STRUCTURAL_KEYS = frozenset(
    {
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
    }
)

VALID_TYPES = frozenset({"null", "boolean", "string", "array", "object", "number", "integer"})
_BAD_POINTER_ESCAPE_RE = re.compile(r"~(?![01])")
_SYNTAX_CHAR_ESCAPES = frozenset("^$\\.*+?()[]{}|/")
_CLASS_CHAR_ESCAPES = _SYNTAX_CHAR_ESCAPES | frozenset("-")
_OUTSIDE_CONTROL_ESCAPES = frozenset("fnrtv")
_CLASS_CONTROL_ESCAPES = frozenset("bfnrtv")
_ASCII_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class SchemaError(ValueError):
    """Raised when the schema graph contains unsupported or malformed constructs."""


def is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_finite_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def decode_json_pointer_segment(segment: str) -> str:
    if _BAD_POINTER_ESCAPE_RE.search(segment):
        raise SchemaError(f'Invalid JSON Pointer escape in segment "{segment}"')
    return segment.replace("~1", "/").replace("~0", "~")


def resolve_defs_ref(root_schema: dict[str, Any], ref_str: Any, path: str) -> tuple[str, Any]:
    if not isinstance(ref_str, str) or not ref_str.startswith("#/$defs/"):
        raise SchemaError(f'{path}: unsupported external or non-$defs $ref "{ref_str}"')
    raw_name = ref_str[len("#/$defs/") :]
    if not raw_name or "/" in raw_name:
        raise SchemaError(f'{path}: unsupported $ref pointer "{ref_str}"')
    def_name = decode_json_pointer_segment(raw_name)
    defs = root_schema.get("$defs")
    if not isinstance(defs, dict) or def_name not in defs:
        raise SchemaError(f"{path}: dangling $ref to missing $defs/{def_name}")
    return def_name, defs[def_name]


def json_equal(a: Any, b: Any) -> bool:
    """JSON-typed deep equality avoiding Python's `True == 1` and `False == 0` coercion."""
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if not (is_finite_number(a) and is_finite_number(b)):
            return False
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(json_equal(a[k], b[k]) for k in a)
    return a == b


def _matches_single_type(type_name: str, instance: Any) -> bool:
    if type_name == "null":
        return instance is None
    if type_name == "boolean":
        return isinstance(instance, bool)
    if type_name == "string":
        return isinstance(instance, str)
    if type_name == "array":
        return isinstance(instance, list)
    if type_name == "object":
        return isinstance(instance, dict)
    if type_name == "number":
        return is_finite_number(instance)
    if type_name == "integer":
        return is_non_bool_int(instance)
    raise SchemaError(f'Unsupported JSON Schema type "{type_name}"')


def _uint_str_gt(left: str, right: str) -> bool:
    """Compares two non-empty ASCII decimal strings without calling `int()`."""
    left_norm = left.lstrip("0") or "0"
    right_norm = right.lstrip("0") or "0"
    return (len(left_norm), left_norm) > (len(right_norm), right_norm)


def _count_capturing_groups(pattern: str) -> int:
    """Counts unescaped `(` outside `[...]` not followed by `?`."""
    count = 0
    in_char_class = False
    i = 0
    length = len(pattern)
    while i < length:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            continue
        if ch == "(" and (i + 1 >= length or pattern[i + 1] != "?"):
            count += 1
        i += 1
    return count


def _parse_brace_quantifier(pattern: str, start: int, path: str) -> int:
    """Validates a `{m}`, `{m,}`, or `{m,n}` quantifier at `start` and returns the `}` index."""
    length = len(pattern)
    j = start + 1
    m_start = j
    while j < length and "0" <= pattern[j] <= "9":
        j += 1
    if j == m_start or j >= length:
        raise SchemaError(
            f'{path}: unsupported unescaped "{{" outside character class in pattern "{pattern}"'
        )
    if pattern[j] == "}":
        return j
    if pattern[j] != ",":
        raise SchemaError(
            f'{path}: unsupported unescaped "{{" outside character class in pattern "{pattern}"'
        )
    m_str = pattern[m_start:j]
    j += 1
    if j >= length:
        raise SchemaError(
            f'{path}: unsupported unescaped "{{" outside character class in pattern "{pattern}"'
        )
    if pattern[j] == "}":
        return j
    n_start = j
    while j < length and "0" <= pattern[j] <= "9":
        j += 1
    if j == n_start or j >= length or pattern[j] != "}":
        raise SchemaError(
            f'{path}: unsupported unescaped "{{" outside character class in pattern "{pattern}"'
        )
    if _uint_str_gt(m_str, pattern[n_start:j]):
        raise SchemaError(
            f'{path}: invalid quantifier bounds "{pattern[start : j + 1]}" in pattern "{pattern}"'
        )
    return j


def _rewrite_end_anchors(pattern: str, path: str = "$") -> str:
    """Rewrites ECMA-262 `/u` patterns for Python `re` parity and fails closed on divergence.

    Rewrites unescaped `$` outside `[...]` to `\\Z` (Python `$` matches before a trailing `\\n`)
    and unescaped `.` outside `[...]` to `[^\\n\\r\\u2028\\u2029]` (ECMA-262 LineTerminators).
    Enforces a strict escape allowlist for the ECMA-262 `/u` ∩ Python `re` intersection:
    - outside `[...]`: SyntaxCharacters (`^$\\.*+?()[]{}|/`), `\\f \\n \\r \\t \\v`,
      `\\0` (not followed by an ASCII digit), backreferences `\\1`..`\\<group_count>`,
      `\\xHH`, and `\\uHHHH`;
    - inside `[...]`: SyntaxCharacters + `\\-`, `\\b \\f \\n \\r \\t \\v`,
      `\\0` (not followed by an ASCII digit), and `\\xHH`.
    Also fails closed on Python inline regex flag groups (`(?[aiLmsux-]+...)`), Python-only
    extension groups (`(?#...)`, `(?P...)`, `(?(...)...)`, `(?>...)`), possessive quantifiers
    (`++`, `*+`, `?+`, `}+`), quantified assertions (`(?=...)`, `(?!...)`, `(?<=...)`,
    `(?<!...)`, `^`, `$`), unescaped literal `]`, `{`, `}` outside `[...]` (other than valid
    `{m}`, `{m,}`, `{m,n}` quantifiers with `m <= n`), and leading unescaped `]` in `[...]` /
    `[^...]` character classes.
    """
    out: list[str] = []
    total_groups = _count_capturing_groups(pattern)
    total_groups_str = str(total_groups)
    in_char_class = False
    prev_was_quantifier = False
    prev_was_assertion = False
    group_stack: list[bool] = []
    i = 0
    length = len(pattern)
    while i < length:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= length:
                raise SchemaError(f'{path}: trailing backslash in pattern "{pattern}"')
            nxt = pattern[i + 1]
            if in_char_class:
                if nxt in _CLASS_CHAR_ESCAPES or nxt in _CLASS_CONTROL_ESCAPES:
                    out.append(ch)
                    out.append(nxt)
                    i += 2
                elif nxt == "0":
                    if i + 2 < length and "0" <= pattern[i + 2] <= "9":
                        raise SchemaError(
                            f'{path}: unsupported multi-digit octal/decimal escape '
                            f'"\\0{pattern[i + 2]}" in pattern "{pattern}"'
                        )
                    out.append("\\0")
                    i += 2
                elif nxt == "x":
                    if (
                        i + 3 < length
                        and pattern[i + 2] in _ASCII_HEX_DIGITS
                        and pattern[i + 3] in _ASCII_HEX_DIGITS
                    ):
                        out.append(pattern[i : i + 4])
                        i += 4
                    else:
                        raise SchemaError(
                            f'{path}: invalid hex escape "\\x" in pattern "{pattern}"'
                        )
                else:
                    raise SchemaError(
                        f'{path}: unsupported regex escape "\\{nxt}" inside character class '
                        f'in pattern "{pattern}"'
                    )
            else:
                if nxt in _SYNTAX_CHAR_ESCAPES or nxt in _OUTSIDE_CONTROL_ESCAPES:
                    out.append(ch)
                    out.append(nxt)
                    i += 2
                elif nxt == "0":
                    if i + 2 < length and "0" <= pattern[i + 2] <= "9":
                        raise SchemaError(
                            f'{path}: unsupported multi-digit octal/decimal escape '
                            f'"\\0{pattern[i + 2]}" in pattern "{pattern}"'
                        )
                    out.append("\\0")
                    i += 2
                elif "1" <= nxt <= "9":
                    j = i + 1
                    while j < length and "0" <= pattern[j] <= "9":
                        j += 1
                    digits = pattern[i + 1 : j]
                    if total_groups == 0 or _uint_str_gt(digits, total_groups_str):
                        raise SchemaError(
                            f'{path}: invalid backreference or octal escape "\\{digits}" '
                            f'in pattern "{pattern}"'
                        )
                    out.append("\\")
                    out.append(digits)
                    i = j
                elif nxt == "x":
                    if (
                        i + 3 < length
                        and pattern[i + 2] in _ASCII_HEX_DIGITS
                        and pattern[i + 3] in _ASCII_HEX_DIGITS
                    ):
                        out.append(pattern[i : i + 4])
                        i += 4
                    else:
                        raise SchemaError(
                            f'{path}: invalid hex escape "\\x" in pattern "{pattern}"'
                        )
                elif nxt == "u":
                    if i + 5 < length and all(
                        c in _ASCII_HEX_DIGITS for c in pattern[i + 2 : i + 6]
                    ):
                        out.append(pattern[i : i + 6])
                        i += 6
                    else:
                        raise SchemaError(
                            f'{path}: invalid unicode escape "\\u" in pattern "{pattern}"'
                        )
                else:
                    raise SchemaError(
                        f'{path}: unsupported regex escape "\\{nxt}" in pattern "{pattern}"'
                    )
            prev_was_quantifier = False
            prev_was_assertion = False
            continue
        if not in_char_class and ch == "[":
            in_char_class = True
            out.append(ch)
            i += 1
            if i < length and pattern[i] == "^":
                out.append("^")
                i += 1
            if i < length and pattern[i] == "]":
                raise SchemaError(
                    f'{path}: unsupported leading "]" in character class (use "\\]") '
                    f'in pattern "{pattern}"'
                )
            prev_was_quantifier = False
            prev_was_assertion = False
            continue
        if in_char_class and ch == "]":
            in_char_class = False
            out.append(ch)
            i += 1
            prev_was_quantifier = False
            prev_was_assertion = False
            continue
        if in_char_class:
            out.append(ch)
            i += 1
            continue
        if pattern[i : i + 3] in ("(?#", "(?P", "(?(", "(?>"):
            raise SchemaError(
                f"{path}: unsupported Python regex extension '{pattern[i : i + 3]}...' in pattern \"{pattern}\""
            )
        if (
            ch == "("
            and i + 2 < length
            and pattern[i + 1] == "?"
            and pattern[i + 2] in "aiLmsux-"
        ):
            raise SchemaError(
                f'{path}: unsupported inline regex flag group in pattern "{pattern}"'
            )
        if pattern[i : i + 4] in ("(?<=", "(?<!"):
            out.append(pattern[i : i + 4])
            group_stack.append(True)
            prev_was_quantifier = False
            prev_was_assertion = False
            i += 4
            continue
        if pattern[i : i + 3] in ("(?=", "(?!"):
            out.append(pattern[i : i + 3])
            group_stack.append(True)
            prev_was_quantifier = False
            prev_was_assertion = False
            i += 3
            continue
        if pattern[i : i + 3] == "(?:":
            out.append("(?:")
            group_stack.append(False)
            prev_was_quantifier = False
            prev_was_assertion = False
            i += 3
            continue
        if ch == "(":
            out.append("(")
            group_stack.append(False)
            prev_was_quantifier = False
            prev_was_assertion = False
            i += 1
            continue
        if ch == ")":
            out.append(")")
            prev_was_assertion = group_stack.pop() if group_stack else False
            prev_was_quantifier = False
            i += 1
            continue
        if ch in ("]", "}"):
            raise SchemaError(
                f'{path}: unsupported unescaped "{ch}" outside character class in pattern "{pattern}"'
            )
        if ch == "{":
            quant_end = _parse_brace_quantifier(pattern, i, path)
            if prev_was_assertion:
                raise SchemaError(
                    f'{path}: unsupported quantified assertion in pattern "{pattern}"'
                )
            out.append(pattern[i : quant_end + 1])
            prev_was_quantifier = True
            prev_was_assertion = False
            i = quant_end + 1
            continue
        if ch in ("*", "+", "?"):
            if prev_was_assertion:
                raise SchemaError(
                    f'{path}: unsupported quantified assertion in pattern "{pattern}"'
                )
            if ch == "+" and prev_was_quantifier:
                raise SchemaError(
                    f'{path}: unsupported possessive quantifier in pattern "{pattern}"'
                )
            out.append(ch)
            # Lazy quantifier (`*?`, `+?`, `??`, `{m,n}?`) does not start a new base quantifier.
            prev_was_quantifier = not (ch == "?" and prev_was_quantifier)
            prev_was_assertion = False
            i += 1
            continue
        if ch == "^":
            out.append("^")
            prev_was_quantifier = False
            prev_was_assertion = True
            i += 1
            continue
        if ch == "$":
            out.append(r"\Z")
            prev_was_quantifier = False
            prev_was_assertion = True
            i += 1
            continue
        if ch == ".":
            out.append(r"[^\n\r\u2028\u2029]")
            prev_was_quantifier = False
            prev_was_assertion = False
            i += 1
            continue
        out.append(ch)
        prev_was_quantifier = False
        prev_was_assertion = False
        i += 1
    return "".join(out)


def _compile_pattern(
    pattern: str,
    path: str,
    pattern_cache: dict[str, re.Pattern[str]],
) -> re.Pattern[str]:
    cached = pattern_cache.get(pattern)
    if cached is not None:
        return cached
    rewritten = _rewrite_end_anchors(pattern, path)
    try:
        compiled = re.compile(rewritten)
    except (re.error, OverflowError, ValueError) as exc:
        raise SchemaError(f'{path}: invalid regex pattern "{pattern}": {exc}') from exc
    pattern_cache[pattern] = compiled
    return compiled


def assert_schema_supported(
    root_schema: dict[str, Any],
    schema: Any,
    path: str = "$",
    visited_defs: set[str] | None = None,
    pattern_cache: dict[str, re.Pattern[str]] | None = None,
) -> dict[str, re.Pattern[str]]:
    if visited_defs is None:
        visited_defs = set()
    if pattern_cache is None:
        pattern_cache = {}
    if isinstance(schema, bool):
        return pattern_cache
    if not isinstance(schema, dict):
        raise SchemaError(f"{path}: invalid JSON Schema node (expected bool or dict)")

    for key in schema:
        if key not in ANNOTATION_KEYS and key not in STRUCTURAL_KEYS:
            raise SchemaError(f'{path}: unsupported JSON Schema keyword "{key}" (fail-closed)')

    if "$ref" in schema:
        def_name, target = resolve_defs_ref(root_schema, schema["$ref"], path)
        if def_name not in visited_defs:
            visited_defs.add(def_name)
            assert_schema_supported(
                root_schema,
                target,
                f"#/$defs/{def_name}",
                visited_defs,
                pattern_cache,
            )

    if "enum" in schema and not isinstance(schema["enum"], list):
        raise SchemaError(f'{path}: "enum" must be a list')

    if "type" in schema:
        ty = schema["type"]
        if isinstance(ty, str):
            if ty not in VALID_TYPES:
                raise SchemaError(f'{path}: unsupported JSON Schema type "{ty}"')
        elif isinstance(ty, list):
            if not ty:
                raise SchemaError(f'{path}: "type" array must not be empty')
            for entry in ty:
                if not isinstance(entry, str):
                    raise SchemaError(f'{path}: "type" array entries must be strings')
                if entry not in VALID_TYPES:
                    raise SchemaError(f'{path}: unsupported JSON Schema type "{entry}"')
        else:
            raise SchemaError(f'{path}: "type" must be a string or list of strings')

    for bound_key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if bound_key in schema and not is_finite_number(schema[bound_key]):
            raise SchemaError(f'{path}: "{bound_key}" must be a finite number')

    for len_key in ("minLength", "maxLength", "minItems", "maxItems"):
        if len_key in schema and (not is_non_bool_int(schema[len_key]) or schema[len_key] < 0):
            raise SchemaError(f'{path}: "{len_key}" must be a non-negative integer')

    if "pattern" in schema:
        if not isinstance(schema["pattern"], str):
            raise SchemaError(f'{path}: "pattern" must be a string')
        _compile_pattern(schema["pattern"], path, pattern_cache)

    if "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
        raise SchemaError(f'{path}: "uniqueItems" must be a boolean')

    if "prefixItems" in schema:
        if not isinstance(schema["prefixItems"], list):
            raise SchemaError(f'{path}: "prefixItems" must be a list')
        for idx, sub in enumerate(schema["prefixItems"]):
            assert_schema_supported(
                root_schema, sub, f"{path}.prefixItems[{idx}]", visited_defs, pattern_cache
            )

    if "items" in schema:
        if isinstance(schema["items"], list):
            raise SchemaError(f'{path}: Draft-07 array-form "items" is unsupported')
        assert_schema_supported(
            root_schema, schema["items"], f"{path}.items", visited_defs, pattern_cache
        )

    if "required" in schema:
        if not isinstance(schema["required"], list) or not all(
            isinstance(k, str) for k in schema["required"]
        ):
            raise SchemaError(f'{path}: "required" must be a list of strings')

    if "properties" in schema:
        if not isinstance(schema["properties"], dict):
            raise SchemaError(f'{path}: "properties" must be a dict')
        for key, prop_schema in schema["properties"].items():
            assert_schema_supported(
                root_schema, prop_schema, f"{path}.properties.{key}", visited_defs, pattern_cache
            )

    if "additionalProperties" in schema:
        assert_schema_supported(
            root_schema,
            schema["additionalProperties"],
            f"{path}.additionalProperties",
            visited_defs,
            pattern_cache,
        )

    for comb_key in ("allOf", "anyOf", "oneOf"):
        if comb_key in schema:
            if not isinstance(schema[comb_key], list):
                raise SchemaError(f'{path}: "{comb_key}" must be a list')
            for idx, sub in enumerate(schema[comb_key]):
                assert_schema_supported(
                    root_schema, sub, f"{path}.{comb_key}[{idx}]", visited_defs, pattern_cache
                )

    return pattern_cache


def _primitive_key(value: Any) -> tuple[str, Any] | None:
    if value is None:
        return ("null", None)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int) or (isinstance(value, float) and math.isfinite(value)):
        return ("num", value)
    if isinstance(value, str):
        return ("str", value)
    return None


def _unique_item_errors(items: list[Any], path: str) -> list[str]:
    errors: list[str] = []
    seen_primitives: dict[tuple[str, Any], int] = {}
    seen_complex: list[tuple[int, Any]] = []

    for idx, item in enumerate(items):
        pkey = _primitive_key(item)
        if pkey is not None:
            if pkey in seen_primitives:
                errors.append(
                    f"{path}: duplicate array item at [{idx}] (matches [{seen_primitives[pkey]}])"
                )
            else:
                seen_primitives[pkey] = idx
        else:
            dup_of = -1
            for prev_idx, prev_val in seen_complex:
                if json_equal(prev_val, item):
                    dup_of = prev_idx
                    break
            if dup_of != -1:
                errors.append(f"{path}: duplicate array item at [{idx}] (matches [{dup_of}])")
            else:
                seen_complex.append((idx, item))

    return errors


def _validate_instance(
    root_schema: dict[str, Any],
    schema: Any,
    instance: Any,
    path: str,
    active_refs: dict[str, set[int]],
    pattern_cache: dict[str, re.Pattern[str]],
    depth: int,
) -> list[str]:
    if depth > MAX_VALIDATION_DEPTH:
        return [
            f"{path}: validation depth {depth} exceeds MAX_VALIDATION_DEPTH ({MAX_VALIDATION_DEPTH})"
        ]

    if isinstance(schema, bool):
        return [] if schema else [f"{path}: rejected by boolean schema false"]

    errors: list[str] = []

    if "$ref" in schema:
        def_name, target = resolve_defs_ref(root_schema, schema["$ref"], path)
        inst_id = id(instance)
        seen = active_refs.get(def_name)
        if seen is not None and inst_id in seen:
            errors.append(f"{path}: cyclic $ref to #/$defs/{def_name} detected")
        else:
            if seen is None:
                seen = set()
                active_refs[def_name] = seen
            seen.add(inst_id)
            try:
                errors.extend(
                    _validate_instance(
                        root_schema, target, instance, path, active_refs, pattern_cache, depth + 1
                    )
                )
            finally:
                seen.discard(inst_id)
                if not seen:
                    active_refs.pop(def_name, None)

    if "const" in schema and not json_equal(instance, schema["const"]):
        errors.append(f"{path}: value does not equal const {schema['const']!r}")

    if "enum" in schema and not any(json_equal(instance, cand) for cand in schema["enum"]):
        errors.append(f"{path}: value {instance!r} not in enum")

    if "type" in schema:
        ty = schema["type"]
        matched = (
            _matches_single_type(ty, instance)
            if isinstance(ty, str)
            else any(_matches_single_type(entry, instance) for entry in ty)
        )
        if not matched:
            errors.append(f"{path}: expected type {ty!r}, got {instance!r}")

    if is_finite_number(instance):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
            errors.append(
                f"{path}: {instance} <= exclusiveMinimum {schema['exclusiveMinimum']}"
            )
        if "exclusiveMaximum" in schema and instance >= schema["exclusiveMaximum"]:
            errors.append(
                f"{path}: {instance} >= exclusiveMaximum {schema['exclusiveMaximum']}"
            )

    if isinstance(instance, str):
        length = len(instance)
        if "minLength" in schema and length < schema["minLength"]:
            errors.append(f"{path}: string length {length} < minLength {schema['minLength']}")
        if "maxLength" in schema and length > schema["maxLength"]:
            errors.append(f"{path}: string length {length} > maxLength {schema['maxLength']}")
        if "pattern" in schema:
            compiled = _compile_pattern(schema["pattern"], path, pattern_cache)
            if compiled.search(instance) is None:
                errors.append(f"{path}: string does not match pattern {schema['pattern']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array length {len(instance)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: array length {len(instance)} > maxItems {schema['maxItems']}")
        if schema.get("uniqueItems") is True:
            errors.extend(_unique_item_errors(instance, path))
        start_items_at = 0
        if "prefixItems" in schema:
            prefix_items = schema["prefixItems"]
            start_items_at = len(prefix_items)
            for idx in range(min(len(instance), len(prefix_items))):
                errors.extend(
                    _validate_instance(
                        root_schema,
                        prefix_items[idx],
                        instance[idx],
                        f"{path}[{idx}]",
                        active_refs,
                        pattern_cache,
                        depth + 1,
                    )
                )
        if "items" in schema:
            for idx in range(start_items_at, len(instance)):
                errors.extend(
                    _validate_instance(
                        root_schema,
                        schema["items"],
                        instance[idx],
                        f"{path}[{idx}]",
                        active_refs,
                        pattern_cache,
                        depth + 1,
                    )
                )

    if isinstance(instance, dict):
        for req_key in schema.get("required", ()):
            if req_key not in instance:
                errors.append(f'{path}: missing required property "{req_key}"')
        props = schema.get("properties")
        if isinstance(props, dict):
            for key, prop_schema in props.items():
                if key in instance:
                    errors.extend(
                        _validate_instance(
                            root_schema,
                            prop_schema,
                            instance[key],
                            f"{path}.{key}",
                            active_refs,
                            pattern_cache,
                            depth + 1,
                        )
                    )
        if "additionalProperties" in schema:
            addl = schema["additionalProperties"]
            for key, val in instance.items():
                if not (isinstance(props, dict) and key in props):
                    errors.extend(
                        _validate_instance(
                            root_schema,
                            addl,
                            val,
                            f"{path}.{key}",
                            active_refs,
                            pattern_cache,
                            depth + 1,
                        )
                    )

    if "allOf" in schema:
        for sub in schema["allOf"]:
            errors.extend(
                _validate_instance(
                    root_schema, sub, instance, path, active_refs, pattern_cache, depth + 1
                )
            )

    if "anyOf" in schema:
        any_pass = False
        limit_errors: list[str] = []
        for sub in schema["anyOf"]:
            sub_errs = _validate_instance(
                root_schema, sub, instance, path, active_refs, pattern_cache, depth + 1
            )
            if not sub_errs:
                any_pass = True
            else:
                for err in sub_errs:
                    if ("MAX_VALIDATION_DEPTH" in err or "cyclic $ref" in err) and err not in limit_errors:
                        limit_errors.append(err)
        if not any_pass:
            errors.append(f"{path}: value matched 0 branches of anyOf")
            errors.extend(limit_errors)

    if "oneOf" in schema:
        passing = 0
        limit_errors = []
        for sub in schema["oneOf"]:
            sub_errs = _validate_instance(
                root_schema, sub, instance, path, active_refs, pattern_cache, depth + 1
            )
            if not sub_errs:
                passing += 1
            else:
                for err in sub_errs:
                    if ("MAX_VALIDATION_DEPTH" in err or "cyclic $ref" in err) and err not in limit_errors:
                        limit_errors.append(err)
        if passing != 1:
            errors.append(f"{path}: expected exactly 1 matching branch of oneOf, got {passing}")
            if passing == 0:
                errors.extend(limit_errors)

    return errors


def validate_against_schema(
    root_schema: dict[str, Any], schema: Any, instance: Any, path: str = "$"
) -> list[str]:
    pattern_cache = assert_schema_supported(root_schema, schema, path, set(), {})
    return _validate_instance(root_schema, schema, instance, path, {}, pattern_cache, 0)


def validate_against_def(root_schema: dict[str, Any], def_name: str, instance: Any) -> list[str]:
    encoded = def_name.replace("~", "~0").replace("/", "~1")
    return validate_against_schema(
        root_schema, {"$ref": f"#/$defs/{encoded}"}, instance, def_name
    )
