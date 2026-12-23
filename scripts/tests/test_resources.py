"""Stdlib unittest invariants for Epic #32 resources specs (#86, #94) against v0.9.0 contract."""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import re
import unicodedata
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "fixtures" / "schema" / "guanxi-contract-v0.9.schema.json"
FIXTURE_PATH = ROOT / "fixtures" / "epic32" / "resources.json"
DOC_RESOURCES = ROOT / "docs" / "architecture" / "resource-access.md"
DOC_SECRETS = ROOT / "docs" / "architecture" / "secret-handling.md"
DOC_README = ROOT / "docs" / "README.md"
CONTRACT_LIB = ROOT / "crates" / "guanxi-contract" / "src" / "lib.rs"

MAX_SAFE_JS_INT = 9_007_199_254_740_991
MAX_U32 = 0xFFFF_FFFF
BUDGET_U64_FIELDS = ("max_usd_micros", "max_tokens", "max_wall_time_ms")
BUDGET_ALL_FIELDS = (*BUDGET_U64_FIELDS, "max_steps")
LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
CAP_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}\Z")
UPPER_METHOD_RE = re.compile(r"^[A-Z]+\Z")
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\Z")
TRUST_RANK = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}


def _parse_semver(val: object) -> tuple[int, int, int] | None:
    if not isinstance(val, str):
        return None
    m = SEMVER_RE.match(val)
    if m is None:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _is_str_list(val: object) -> bool:
    return isinstance(val, list) and all(isinstance(x, str) for x in val)


def _parse_delegation_rules(rules: object) -> tuple[bool, int] | None:
    if not isinstance(rules, dict):
        return None
    allow = rules.get("allow_subgrant", False)
    depth = rules.get("max_depth", 0)
    if not isinstance(allow, bool) or not _is_js_safe_nonneg_int(depth):
        return None
    return allow, depth


def _compute_delegation_diff(old_rules: object, new_rules: object) -> list[str]:
    old_parsed = (False, 0) if old_rules is None else _parse_delegation_rules(old_rules)
    new_parsed = (False, 0) if new_rules is None else _parse_delegation_rules(new_rules)
    if old_parsed is None or new_parsed is None:
        raise ValueError("invalid delegation_rules")
    old_allow, old_depth = old_parsed
    new_allow, new_depth = new_parsed
    changes: list[str] = []
    if old_allow != new_allow:
        changes.append(f"allow_subgrant:{str(old_allow).lower()}->{str(new_allow).lower()}")
    if old_depth != new_depth:
        changes.append(f"max_depth:{old_depth}->{new_depth}")
    return changes


def _validate_optional_expiry(exp: object) -> tuple[bool, str]:
    if exp is None:
        return True, "OK"
    if not isinstance(exp, int) or isinstance(exp, bool):
        return False, "INVALID_TTL"
    if exp < 0:
        return False, "NEGATIVE_VALUE"
    if exp > MAX_SAFE_JS_INT:
        return False, "UNSAFE_JS_INT"
    return True, "OK"


def _is_nonneg_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_js_safe_nonneg_int(val: object) -> bool:
    return _is_nonneg_int(val) and val <= MAX_SAFE_JS_INT


def _is_clean_grant_id(gid: object) -> bool:
    return (
        isinstance(gid, str)
        and bool(gid)
        and len(gid.encode("utf-8")) <= 256
        and gid == gid.strip()
        and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in gid)
    )


def _validate_budget(budget: object) -> tuple[bool, str]:
    if not isinstance(budget, dict):
        return False, "INVALID_BUDGET"
    for k in BUDGET_ALL_FIELDS:
        v = budget.get(k)
        if not isinstance(v, int) or isinstance(v, bool):
            return False, "INVALID_BUDGET"
        if v < 0:
            return False, "NEGATIVE_VALUE"
    if any(budget[k] > MAX_SAFE_JS_INT for k in BUDGET_U64_FIELDS):
        return False, "UNSAFE_JS_INT"
    if budget["max_steps"] > MAX_U32:
        return False, "UNSAFE_JS_INT"
    return True, "OK"


def _is_safe_posix_path(path: str) -> bool:
    if not path or not path.startswith("/") or "\\" in path:
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return False
    return all(seg not in (".", "..") for seg in path.split("/"))


def _is_safe_http_prefix(path: str) -> bool:
    if not _is_safe_posix_path(path):
        return False
    return not any(c.isspace() or ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F or c in "?#" for c in path)


def _is_safe_request_path(path: str) -> bool:
    if not _is_safe_http_prefix(path):
        return False
    low = path.lower()
    return not any(tok in low for tok in ("%00", "%20", "%23", "%25", "%2e", "%2f", "%3f", "%5c"))


def _is_non_root_posix_path(path: str) -> bool:
    return _is_safe_posix_path(path) and any(seg for seg in path.split("/"))


def _is_path_within(target: str, base: str) -> bool:
    if not _is_non_root_posix_path(target) or not _is_non_root_posix_path(base):
        return False
    t_segs = [s for s in target.split("/") if s]
    b_segs = [s for s in base.split("/") if s]
    return len(t_segs) >= len(b_segs) and t_segs[: len(b_segs)] == b_segs


def _is_path_within_prefix(target: str, base: str) -> bool:
    if not _is_safe_request_path(target) or not _is_safe_request_path(base):
        return False
    return _is_path_within(target, base)


def _effective_taint(web_tainted: bool, taint_level: str) -> str:
    if taint_level == "untrusted_external":
        return "untrusted_external"
    if taint_level == "untrusted_web":
        return "untrusted_web"
    if taint_level == "clean_user_intent":
        return "untrusted_web" if web_tainted else "clean_user_intent"
    # Fail-closed on unknown/non-canonical taint_level (closed enum in Rust).
    return "unknown_taint"


_IDNA_INVISIBLE_OR_FORMAT_EXTRA = frozenset(
    {
        "\u034F",
        "\u115F",
        "\u1160",
        "\u17B4",
        "\u17B5",
        "\u2065",
        "\u2800",
        "\u3164",
        "\uFFA0",
        "\U0001D159",
        "\uFFFC",
        "\uFFFD",
        ".",
        "\u3002",
        "\uFF0E",
        "\uFF61",
    }
)


def _is_blocked_idna_char(ch: str) -> bool:
    cp = ord(ch)
    if cp < 0x20 or 0x7F <= cp <= 0x9F or ch.isspace():
        return True
    if 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True
    if ch in _IDNA_INVISIBLE_OR_FORMAT_EXTRA:
        return True
    if unicodedata.category(ch) in {"Cc", "Cf", "Co", "Cs"}:
        return True
    return ch.isupper() or ch.lower() != ch


def _is_valid_punycode_body(puny_body: str) -> bool:
    if not puny_body or len(puny_body) > 59:
        return False
    base, tmin, tmax, skew, damp, initial_bias, initial_n = 36, 1, 26, 38, 700, 72, 128
    if "-" in puny_body:
        basic, encoded = puny_body.rsplit("-", 1)
        if not basic:
            return False
    else:
        basic, encoded = "", puny_body
    if not encoded:
        return False
    decoded = list(basic)
    n, i, bias, pos, saw_non_ascii = initial_n, 0, initial_bias, 0, False
    while pos < len(encoded):
        oldi, w, k = i, 1, base
        while True:
            if pos >= len(encoded):
                return False
            ch_enc = encoded[pos]
            pos += 1
            if "a" <= ch_enc <= "z":
                digit = ord(ch_enc) - ord("a")
            elif "0" <= ch_enc <= "9":
                digit = 26 + ord(ch_enc) - ord("0")
            else:
                return False
            i += digit * w
            if i > MAX_U32:
                return False
            if k <= bias:
                t = tmin
            elif k >= bias + tmax:
                t = tmax
            else:
                t = k - bias
            if digit < t:
                break
            w *= base - t
            if w > MAX_U32:
                return False
            k += base
            if k > MAX_U32:
                return False
        len_plus_one = len(decoded) + 1
        if len_plus_one > 63:
            return False
        delta = i - oldi
        delta = delta // damp if len(decoded) == len(basic) else delta // 2
        delta += delta // len_plus_one
        ak = 0
        while delta > ((base - tmin) * tmax) // 2:
            delta //= base - tmin
            ak += base
        bias = ak + ((base - tmin + 1) * delta) // (delta + skew)
        n += i // len_plus_one
        if n > 0x10FFFF or n < initial_n or 0xD800 <= n <= 0xDFFF:
            return False
        i %= len_plus_one
        ch = chr(n)
        if _is_blocked_idna_char(ch):
            return False
        decoded.insert(i, ch)
        i += 1
        if i > MAX_U32:
            return False
        saw_non_ascii = True
    if not saw_non_ascii or not decoded:
        return False
    if decoded[0] == "-" or decoded[-1] == "-":
        return False
    if len(decoded) >= 4 and decoded[2] == "-" and decoded[3] == "-":
        return False
    if unicodedata.category(decoded[0]) in {"Mn", "Mc", "Me"}:
        return False
    return unicodedata.is_normalized("NFC", "".join(decoded))


def _is_canonical_https_origin(origin: str) -> bool:
    if not origin.startswith("https://"):
        return False
    auth = origin[len("https://") :]
    if not auth or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or ch in " \t\n\x0b\x0c\r/?#@\\[]"
        for ch in auth
    ):
        return False
    if ":" in auth:
        parts = auth.split(":")
        if len(parts) != 2:
            return False
        host, port_s = parts
        if not port_s or len(port_s) > 5 or port_s.startswith("0") or not all("0" <= c <= "9" for c in port_s):
            return False
        port = int(port_s)
        if port == 0 or port == 443 or port > 65535:
            return False
    else:
        host = auth
    if not host or len(host) > 253 or host.startswith(".") or host.endswith("."):
        return False
    if not all(("a" <= c <= "z") or ("0" <= c <= "9") or c in "-." for c in host):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for lb in labels:
        if not lb or len(lb) > 63 or lb.startswith("-") or lb.endswith("-"):
            return False
        if lb[2:4] == "--" and not lb.startswith("xn--"):
            return False
        if lb.startswith("xn--") and not _is_valid_punycode_body(lb[4:]):
            return False
    tld = labels[-1]
    if tld in {"localhost", "local", "internal", "localdomain", "onion", "arpa"}:
        return False
    if host.endswith((".home.arpa", ".in-addr.arpa", ".ip6.arpa")):
        return False
    is_alpha_tld = len(tld) >= 2 and all("a" <= c <= "z" for c in tld)
    is_puny_tld = tld.startswith("xn--") and len(tld) >= 6
    return is_alpha_tld or is_puny_tld


_FULLWIDTH_DIGIT_TRANS = str.maketrans({chr(0xFF10 + i): str(i) for i in range(10)})
_PAN_SPACE_ZW = r"[ \t\u00A0\u200B-\u200F\u202F\u2060-\u2064\uFEFF\u3000]"
_PAN_HYPHEN = r"[-\u00AD\u2010-\u2015\u2212\uFF0D]"
_PAN_SOFT = r"[._/\uFF0E\uFF3F\uFF0F]"
_PAN_SEP = (
    rf"(?:{_PAN_SPACE_ZW}*(?:{_PAN_HYPHEN}|{_PAN_SOFT}){_PAN_SPACE_ZW}*"
    rf"|{_PAN_SPACE_ZW}*(?:\r?\n){_PAN_SPACE_ZW}*"
    rf"|{_PAN_SPACE_ZW}+)"
)
DIGIT_RUN_RE = re.compile(rf"[0-9]+(?:{_PAN_SEP}[0-9]+)*")
_INVISIBLE_FILLER_EXTRA = frozenset(
    {"\u115F", "\u1160", "\u2800", "\u3164", "\uFFA0", "\u034F", "\u17B4", "\u17B5"}
)


def _is_card_boundary_alnum(ch: str) -> bool:
    if ch in _INVISIBLE_FILLER_EXTRA or unicodedata.category(ch) == "Cf":
        return False
    return ch.isalnum()


def _matches_known_card_iin(digits: list[int], is_multi_group: bool = False) -> bool:
    """Reference mirror of crates/guanxi-contract/src/vault_ipc/bank_card.rs IIN table."""
    n = len(digits)
    if not (13 <= n <= 19):
        return False
    p2 = digits[0] * 10 + digits[1]
    p3 = p2 * 10 + digits[2]
    p4 = p3 * 10 + digits[3]
    p6 = p4 * 100 + digits[4] * 10 + digits[5]
    if digits[0] == 4 and n in (13, 16, 19):  # Visa
        return True
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and n == 16:  # Mastercard
        return True
    if 2200 <= p4 <= 2204 and 16 <= n <= 19:  # Mir
        return True
    if p2 in (34, 37) and n == 15:  # Amex
        return True
    if (300 <= p3 <= 305 or p4 == 3095 or p2 == 36 or 38 <= p2 <= 39) and n in (14, 16, 19):  # Diners
        return True
    if p2 == 62 and 16 <= n <= 19:  # UnionPay
        return True
    if (p4 == 6011 or 644 <= p3 <= 649 or p2 == 65) and n in (16, 19):  # Discover
        return True
    if 3528 <= p4 <= 3589 and 16 <= n <= 19:  # JCB
        return True
    if (p4 == 6304 or p6 == 639002 or p2 == 67 or 56 <= p2 <= 58) and 13 <= n <= 19:  # Maestro
        return True
    if p2 == 50 and (16 <= n <= 19 or (is_multi_group and 13 <= n <= 15)):  # Maestro 50 (skip 13-digit OGRN)
        return True
    return False


def _passes_luhn_digits(digits: list[int]) -> bool:
    total = 0
    double = False
    for d in reversed(digits):
        v = d * 2 if double else d
        if v > 9:
            v -= 9
        total += v
        double = not double
    return total % 10 == 0


def _find_card_candidate(raw: str) -> tuple[bool, bool]:
    """Return (has_valid_iin_luhn_card, has_extra_digits_outside_card)."""
    norm = raw.translate(_FULLWIDTH_DIGIT_TRANS)
    runs = list(DIGIT_RUN_RE.finditer(norm))
    for run in runs:
        run_start = run.start()
        all_groups = list(re.finditer(r"[0-9]+", run.group(0)))
        segments: list[list[tuple[int, str]]] = []
        cur_seg: list[tuple[int, str]] = []
        for idx, gm in enumerate(all_groups):
            abs_s = run_start + gm.start()
            abs_e = run_start + gm.end()
            left_ok = abs_s == 0 or not _is_card_boundary_alnum(norm[abs_s - 1])
            right_ok = abs_e == len(norm) or not _is_card_boundary_alnum(norm[abs_e])
            if left_ok and right_ok:
                cur_seg.append((idx, gm.group(0)))
            elif cur_seg:
                segments.append(cur_seg)
                cur_seg = []
        if cur_seg:
            segments.append(cur_seg)
        for seg in segments:
            for i in range(len(seg)):
                acc: list[int] = []
                for j in range(i, len(seg)):
                    acc.extend(int(ch) for ch in seg[j][1])
                    if len(acc) > 19:
                        break
                    if _matches_known_card_iin(acc, is_multi_group=(j > i)) and _passes_luhn_digits(acc):
                        first_idx = seg[i][0]
                        last_idx = seg[j][0]
                        extra = len(runs) > 1 or first_idx > 0 or last_idx + 1 < len(all_groups)
                        return True, extra
    return False, False


def _evaluate_subgrant(
    parent: dict,
    parent_ext: dict,
    req: dict,
    *,
    revoked_ids: set[str],
    grant_store: dict[str, dict] | None = None,
    ancestor_policy_ext: dict[str, dict] | None = None,
    sibling_reserved_budget: dict[str, int] | None = None,
) -> tuple[bool, str]:
    if not _is_clean_grant_id(parent.get("grant_id")) or not _is_clean_grant_id(req.get("requested_grant_id")):
        return False, "INVALID_GRANT_ID"

    # Walk full ancestor chain parent -> ... -> root (fail-closed on missing links, cycles, revocation, widening).
    chain: list[dict] = [parent]
    seen_ids: set[str] = {parent["grant_id"]}
    min_chain_max_depth: int | None = None
    cur = parent
    while cur.get("parent_grant_id") is not None:
        anc_id = cur["parent_grant_id"]
        if not _is_clean_grant_id(anc_id) or anc_id in seen_ids:
            return False, "CHAIN_CYCLE"
        if grant_store is None or anc_id not in grant_store:
            return False, "CHAIN_INCOMPLETE"
        anc = grant_store[anc_id]
        if not _is_clean_grant_id(anc.get("grant_id")) or anc["grant_id"] != anc_id:
            return False, "CHAIN_INCOMPLETE"
        if TRUST_RANK[cur["max_trust"]] > TRUST_RANK[anc["max_trust"]]:
            return False, "TRUST_ESCALATION"
        cb_ok, cb_r = _validate_budget(cur["budget"])
        ab_ok, ab_r = _validate_budget(anc["budget"])
        if not cb_ok:
            return False, cb_r
        if not ab_ok:
            return False, ab_r
        if any(cur["budget"][k] > anc["budget"][k] for k in BUDGET_ALL_FIELDS):
            return False, "BUDGET_EXCEEDED"
        anc_exp_ok, anc_exp_r = _validate_optional_expiry(anc.get("expires_at_ms"))
        if not anc_exp_ok:
            return False, anc_exp_r
        cur_exp_ok, cur_exp_r = _validate_optional_expiry(cur.get("expires_at_ms"))
        if not cur_exp_ok:
            return False, cur_exp_r
        anc_exp = anc.get("expires_at_ms")
        cur_exp = cur.get("expires_at_ms")
        if anc_exp is not None and (cur_exp is None or cur_exp > anc_exp):
            return False, "TTL_EXCEEDED"
        for p in anc["allowed_paths"]:
            if not _is_non_root_posix_path(p):
                return False, "INVALID_PATH"
        for p in cur["allowed_paths"]:
            if not _is_non_root_posix_path(p):
                return False, "INVALID_PATH"
            if not any(_is_path_within(p, base) for base in anc["allowed_paths"]):
                return False, "PATH_OUTSIDE_PARENT"
        cur_ext = parent_ext if cur is parent else (ancestor_policy_ext or {}).get(cur["grant_id"])
        anc_ext = (ancestor_policy_ext or {}).get(anc_id)
        if not isinstance(cur_ext, dict) or not isinstance(anc_ext, dict):
            return False, "CHAIN_INCOMPLETE"
        if (
            not _is_js_safe_nonneg_int(cur_ext.get("revocation_epoch"))
            or not _is_js_safe_nonneg_int(anc_ext.get("revocation_epoch"))
            or cur_ext["revocation_epoch"] != anc_ext["revocation_epoch"]
        ):
            return False, "STALE_EPOCH"
        if (
            not _is_js_safe_nonneg_int(cur_ext.get("permission_revision"))
            or not _is_js_safe_nonneg_int(anc_ext.get("permission_revision"))
            or cur_ext["permission_revision"] != anc_ext["permission_revision"]
        ):
            return False, "STALE_REVISION"
        cur_ops = cur_ext.get("allowed_ops")
        anc_ops = anc_ext.get("allowed_ops")
        if not _is_str_list(cur_ops) or not _is_str_list(anc_ops) or not set(cur_ops).issubset(anc_ops):
            return False, "OP_WIDENING"
        cur_zones = cur_ext.get("egress_zones")
        anc_zones = anc_ext.get("egress_zones")
        if not _is_str_list(cur_zones) or not _is_str_list(anc_zones) or not set(cur_zones).issubset(anc_zones):
            return False, "EGRESS_WIDENING"
        if "delegation_rules" not in cur_ext or "delegation_rules" not in anc_ext:
            return False, "SUBGRANT_DENIED"
        cur_rules = _parse_delegation_rules(cur_ext["delegation_rules"])
        anc_rules = _parse_delegation_rules(anc_ext["delegation_rules"])
        if cur_rules is None or anc_rules is None:
            return False, "INVALID_DELEGATION_RULES"
        _, cur_max_depth = cur_rules
        anc_allow, anc_max_depth = anc_rules
        if not anc_allow:
            return False, "SUBGRANT_DENIED"
        if cur_max_depth > anc_max_depth:
            return False, "MAX_DEPTH_EXCEEDED"
        min_chain_max_depth = anc_max_depth if min_chain_max_depth is None else min(min_chain_max_depth, anc_max_depth)
        chain.append(anc)
        seen_ids.add(anc_id)
        cur = anc

    req_id = req["requested_grant_id"]
    if req_id in seen_ids:
        return False, "INVALID_GRANT_ID"
    if req_id in revoked_ids or any(node["grant_id"] in revoked_ids for node in chain):
        return False, "CHAIN_REVOKED"

    if "delegation_rules" not in parent_ext:
        return False, "SUBGRANT_DENIED"
    p_rules = _parse_delegation_rules(parent_ext["delegation_rules"])
    if p_rules is None:
        return False, "INVALID_DELEGATION_RULES"
    p_allow, p_max_depth = p_rules
    if not p_allow:
        return False, "SUBGRANT_DENIED"
    child_depth = len(chain)  # root=0, parent=len(chain)-1, child=len(chain)
    effective_max_depth = p_max_depth if min_chain_max_depth is None else min(min_chain_max_depth, p_max_depth)
    if child_depth > effective_max_depth:
        return False, "MAX_DEPTH_EXCEEDED"

    if (
        not _is_js_safe_nonneg_int(req.get("revocation_epoch"))
        or not _is_js_safe_nonneg_int(parent_ext.get("revocation_epoch"))
        or req["revocation_epoch"] != parent_ext["revocation_epoch"]
    ):
        return False, "STALE_EPOCH"
    if (
        not _is_js_safe_nonneg_int(req.get("permission_revision"))
        or not _is_js_safe_nonneg_int(parent_ext.get("permission_revision"))
        or req["permission_revision"] != parent_ext["permission_revision"]
    ):
        return False, "STALE_REVISION"
    if TRUST_RANK[req["max_trust"]] > TRUST_RANK[parent["max_trust"]]:
        return False, "TRUST_ESCALATION"

    b_ok, b_reason = _validate_budget(req["budget"])
    if not b_ok:
        return False, b_reason
    p_exp_ok, p_exp_r = _validate_optional_expiry(parent.get("expires_at_ms"))
    if not p_exp_ok:
        return False, p_exp_r
    r_exp_ok, r_exp_r = _validate_optional_expiry(req["expires_at_ms"])
    if not r_exp_ok:
        return False, r_exp_r
    r_exp = req["expires_at_ms"]
    pb = parent["budget"]
    pb_ok, pb_reason = _validate_budget(pb)
    if not pb_ok:
        return False, pb_reason
    if any(req["budget"][k] > pb[k] for k in BUDGET_ALL_FIELDS):
        return False, "BUDGET_EXCEEDED"

    remaining = parent_ext["remaining_shared_budget"]
    rem_ok, rem_reason = _validate_budget(remaining)
    if not rem_ok:
        return False, rem_reason
    if any(remaining[k] > pb[k] for k in BUDGET_ALL_FIELDS):
        return False, "BUDGET_EXCEEDED"
    sib = sibling_reserved_budget or {k: 0 for k in BUDGET_ALL_FIELDS}
    sib_ok, sib_reason = _validate_budget(sib)
    if not sib_ok:
        return False, sib_reason
    if any(sib[k] + req["budget"][k] > remaining[k] for k in BUDGET_ALL_FIELDS):
        return False, "SHARED_RESERVE_EXHAUSTED"

    p_exp = parent["expires_at_ms"]
    if p_exp is not None and (r_exp is None or r_exp > p_exp):
        return False, "TTL_EXCEEDED"
    for p in parent["allowed_paths"]:
        if not _is_non_root_posix_path(p):
            return False, "INVALID_PATH"
    for p in req["allowed_paths"]:
        if not _is_non_root_posix_path(p):
            return False, "INVALID_PATH"
        if not any(_is_path_within(p, base) for base in parent["allowed_paths"]):
            return False, "PATH_OUTSIDE_PARENT"
    req_ops = req.get("allowed_ops")
    parent_ops = parent_ext.get("allowed_ops")
    if not _is_str_list(req_ops) or not _is_str_list(parent_ops) or not set(req_ops).issubset(parent_ops):
        return False, "OP_WIDENING"
    req_zones = req.get("egress_zones")
    parent_zones = parent_ext.get("egress_zones")
    if not _is_str_list(req_zones) or not _is_str_list(parent_zones) or not set(req_zones).issubset(parent_zones):
        return False, "EGRESS_WIDENING"
    return True, "ALLOW"


def _evaluate_execution(
    *,
    channel: str,
    rpc_id: int | str,
    precheck_allowed: bool,
    manifest: dict,
    pinned_manifest_sha256: str | None,
    pinned_artifact_sha256: str | None,
    approved_target_origin: str,
    req_target_origin: str,
    approved_action_sha256: str | None,
    known_constraints: set[str],
    required_baseline_constraints: set[str],
    os_caps: set[str],
    runtime_manifest_schema: str = "1.0.0",
    require_manifest_schema_min: bool = True,
    owner: str = "owner-1",
    profile: str = "prof-1",
    method: str = "capability.invoke",
    access_revoked: bool = False,
    operation_key: str,
    seen_ops: dict[tuple[str, str, str, str], str],
    params_digest: str | None,
) -> tuple[bool, str, int]:
    del rpc_id  # JSON-RPC id correlates responses only; never used as idempotency key
    del precheck_allowed  # policy.evaluate pre-check NEVER bypasses execution gate
    if channel not in {"cli", "rpc", "ui_button", "mcp", "builtin"}:
        return False, "UNKNOWN_CHANNEL", 0
    if access_revoked:
        return False, "ACCESS_REVOKED", 0
    if not isinstance(pinned_manifest_sha256, str) or not LOWER_SHA256_RE.match(pinned_manifest_sha256):
        return False, "INVALID_MANIFEST_DIGEST", 0
    actual_manifest_sha = hashlib.sha256(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if actual_manifest_sha != pinned_manifest_sha256:
        return False, "MANIFEST_DIGEST_MISMATCH", 0
    runtime_ver = _parse_semver(runtime_manifest_schema)
    if runtime_ver is None:
        return False, "INVALID_MANIFEST_SCHEMA", 0
    has_v35_fields = any(
        k in manifest
        for k in ("artifact_sha256", "requested_resources", "required_constraints", "delegation_rules")
    )
    if "manifest_schema_min" not in manifest:
        if require_manifest_schema_min or has_v35_fields:
            return False, "MANIFEST_SCHEMA_MIN_MISSING", 0
    else:
        min_ver = _parse_semver(manifest["manifest_schema_min"])
        if min_ver is None:
            return False, "INVALID_MANIFEST_SCHEMA", 0
        if runtime_ver < min_ver:
            return False, "INCOMPATIBLE_MANIFEST_SCHEMA", 0
    art_sha = manifest.get("artifact_sha256")
    if (
        not isinstance(pinned_artifact_sha256, str)
        or not LOWER_SHA256_RE.match(pinned_artifact_sha256)
        or not isinstance(art_sha, str)
        or not LOWER_SHA256_RE.match(art_sha)
    ):
        return False, "INVALID_ARTIFACT_DIGEST", 0
    if art_sha != pinned_artifact_sha256:
        return False, "ARTIFACT_CHANGED", 0
    if req_target_origin != approved_target_origin:
        return False, "TARGET_ORIGIN_CHANGED", 0
    if (
        not isinstance(approved_action_sha256, str)
        or not LOWER_SHA256_RE.match(approved_action_sha256)
        or not isinstance(params_digest, str)
        or not LOWER_SHA256_RE.match(params_digest)
    ):
        return False, "INVALID_ACTION_DIGEST", 0
    if params_digest != approved_action_sha256:
        return False, "ACTION_DIGEST_MISMATCH", 0
    raw_constraints = manifest.get("required_constraints", [])
    if not isinstance(raw_constraints, list) or not all(isinstance(c, str) for c in raw_constraints):
        return False, "MISSING_MANDATORY_CONSTRAINT", 0
    declared = set(raw_constraints)
    if not required_baseline_constraints.issubset(declared):
        return False, "MISSING_MANDATORY_CONSTRAINT", 0
    if not declared.issubset(known_constraints):
        return False, "UNKNOWN_MANDATORY_CONSTRAINT", 0
    if not declared.issubset(os_caps):
        return False, "OS_ISOLATION_UNAVAILABLE", 0
    # ADR-0007: replay returns cached outcome ONLY after current authorization/integrity checks
    # pass, and operation_key uniqueness is scoped to (owner, profile, method).
    scoped_key = (owner, profile, method, operation_key)
    if scoped_key in seen_ops:
        if seen_ops[scoped_key] != params_digest:
            return False, "OP_KEY_CONFLICT", 0
        return True, "IDEMPOTENT_REPLAY", 0
    seen_ops[scoped_key] = params_digest
    return True, "EXECUTED", 1


def _validate_binding_struct(binding: dict) -> tuple[bool, str]:
    if not _is_canonical_https_origin(binding["origin"]):
        return False, "NON_CANONICAL_ORIGIN"
    allowed_classes = binding.get("allowed_classes")
    if (
        not isinstance(allowed_classes, list)
        or not allowed_classes
        or len(set(allowed_classes)) != len(allowed_classes)
    ):
        return False, "INVALID_ALLOWED_CLASSES"
    allowed_methods = binding.get("allowed_methods")
    if not isinstance(allowed_methods, list) or not all(
        isinstance(m, str) and bool(UPPER_METHOD_RE.match(m)) for m in allowed_methods
    ):
        return False, "INVALID_ALLOWED_METHOD"
    path_prefixes = binding.get("path_prefixes")
    if not isinstance(path_prefixes, list) or not all(
        isinstance(p, str) and _is_safe_http_prefix(p) for p in path_prefixes
    ):
        return False, "INVALID_PATH_PREFIX"
    sha = binding.get("policy_sha256")
    if sha is not None and (not isinstance(sha, str) or not LOWER_SHA256_RE.match(sha)):
        return False, "INVALID_POLICY_SHA"
    verified = binding.get("verified_at_ms")
    if not _is_js_safe_nonneg_int(verified):
        return False, "UNSAFE_JS_INT"
    exp = binding.get("expires_at_ms")
    if exp is not None:
        if not _is_js_safe_nonneg_int(exp):
            return False, "UNSAFE_JS_INT"
        if exp <= verified:
            return False, "INVALID_EXPIRY_ORDER"
    budget = binding.get("max_budget")
    if budget is not None:
        b_ok, b_reason = _validate_budget(budget)
        if not b_ok:
            return False, b_reason
    if "bank_card" in allowed_classes:
        if budget is None:
            return False, "MISSING_BUDGET"
        if exp is None:
            return False, "MISSING_EXPIRY"
    return True, "OK"


def _binding_struct_valid(binding: dict) -> bool:
    return _validate_binding_struct(binding)[0]


def _preliminary_matches(binding: dict, req: dict) -> bool:
    if binding["revoked"] or not _binding_struct_valid(binding):
        return False
    if not _is_canonical_https_origin(req["origin"]):
        return False
    if req["origin"] != binding["origin"]:
        return False
    if req["sensitivity_class"] not in binding["allowed_classes"]:
        return False
    now_ms = req["now_ms"]
    if now_ms < binding["verified_at_ms"]:
        return False
    if binding["expires_at_ms"] is not None and now_ms >= binding["expires_at_ms"]:
        return False
    return True


def _authorize_destination(
    binding: dict,
    req: dict,
    *,
    pinned_policy_sha256: str | None = None,
    spent_usd_micros: int = 0,
    spent_tokens: int = 0,
    spent_wall_time_ms: int = 0,
    spent_steps: int = 0,
) -> tuple[bool, str]:
    if not _is_canonical_https_origin(req["origin"]) or not _is_canonical_https_origin(binding["origin"]):
        return False, "NON_CANONICAL_ORIGIN"
    if binding["revoked"]:
        return False, "BINDING_REVOKED"
    struct_ok, struct_reason = _validate_binding_struct(binding)
    if not struct_ok:
        return False, struct_reason
    now_ms = req["now_ms"]
    if (
        not _is_js_safe_nonneg_int(now_ms)
        or now_ms < binding["verified_at_ms"]
        or (binding["expires_at_ms"] is not None and now_ms >= binding["expires_at_ms"])
    ):
        return False, "BINDING_EXPIRED"
    if req["origin"] != binding["origin"]:
        return False, "ORIGIN_MISMATCH"
    if req["sensitivity_class"] not in binding["allowed_classes"]:
        return False, "CLASS_NOT_ALLOWED"
    if not binding.get("policy_sha256") or not LOWER_SHA256_RE.match(binding["policy_sha256"]):
        return False, "INVALID_POLICY_SHA"
    if (
        not isinstance(pinned_policy_sha256, str)
        or not LOWER_SHA256_RE.match(pinned_policy_sha256)
        or binding["policy_sha256"] != pinned_policy_sha256
    ):
        return False, "POLICY_DIGEST_MISMATCH"
    if binding.get("max_budget") is None:
        return False, "MISSING_BUDGET"
    if binding.get("peer_scope") != "owner_local_only":
        return False, "UNKNOWN_PEER_SCOPE"
    if req["is_guest_peer"]:
        return False, "OWNER_LOCAL_ONLY"
    if _effective_taint(req["web_tainted"], req["taint_level"]) != "clean_user_intent":
        return False, "TAINT_DENIED"
    if not binding["allowed_methods"] or req["method"] not in binding["allowed_methods"]:
        return False, "METHOD_DENIED"
    if not any(_is_path_within_prefix(req["path"], pref) for pref in binding["path_prefixes"]):
        return False, "PATH_PREFIX_DENIED"
    budget_dims = [
        ("max_usd_micros", req["cost_usd_micros"], spent_usd_micros),
        ("max_tokens", req.get("cost_tokens", 0), spent_tokens),
        ("max_wall_time_ms", req.get("cost_wall_time_ms", 0), spent_wall_time_ms),
        ("max_steps", req.get("cost_steps", 0), spent_steps),
    ]
    for field, cost, spent in budget_dims:
        if not _is_nonneg_int(cost) or not _is_nonneg_int(spent):
            return False, "INVALID_BUDGET"
        limit = binding["max_budget"][field]
        if cost > limit:
            return False, "BUDGET_EXCEEDED"
        if spent + cost > limit:
            return False, "CUMULATIVE_BUDGET_EXCEEDED"
    if not req["idempotent_retry"]:
        return False, "NOT_IDEMPOTENT"
    return True, "ALLOW"


def _resolve_effective_label_policy(
    classes: list[str],
    labels: list[dict],
    *,
    known_classes: set[str],
    known_labels: set[str],
    daily_grant_ttl_ms: int,
    base_ttl_ms: int,
    base_egress: set[str],
    base_budget: dict[str, int] | None = None,
) -> tuple[bool, str, dict]:
    if not classes or any(c not in known_classes for c in classes):
        return False, "UNKNOWN_CLASS_FAIL_CLOSED", {}
    if not _is_js_safe_nonneg_int(daily_grant_ttl_ms) or not _is_js_safe_nonneg_int(base_ttl_ms):
        return False, "INVALID_TTL", {}
    budget: dict[str, int] | None = None
    if base_budget is not None:
        bb_ok, bb_reason = _validate_budget(base_budget)
        if not bb_ok:
            return False, bb_reason, {}
        budget = dict(base_budget)
    deny_rules: set[str] = set()
    if "bank_card" in classes:
        deny_rules.add("BANK_CARD_DENY")
    deny_ops: set[str] = set()
    egress = set(base_egress)
    ttl_ms = min(daily_grant_ttl_ms, base_ttl_ms)
    for lbl in labels:
        if not isinstance(lbl, dict) or not isinstance(lbl.get("label"), str) or not lbl["label"]:
            return False, "UNKNOWN_MANDATORY_CONSTRAINT", {}
        if lbl.get("clears_rules"):
            return False, "WEAKENING_LABEL_DENY", {}
        if lbl.get("unknown_mandatory") or lbl["label"] not in known_labels:
            return False, "UNKNOWN_MANDATORY_CONSTRAINT", {}
        deny_ops.update(lbl.get("adds_deny_ops", []))
        if "allowed_egress_zones" in lbl:
            egress &= set(lbl["allowed_egress_zones"])
        if "max_ttl_ms" in lbl:
            if not _is_js_safe_nonneg_int(lbl["max_ttl_ms"]):
                return False, "INVALID_TTL", {}
            ttl_ms = min(ttl_ms, lbl["max_ttl_ms"])
        if "max_budget" in lbl:
            lb_ok, lb_reason = _validate_budget(lbl["max_budget"])
            if not lb_ok:
                return False, lb_reason, {}
            if budget is None:
                budget = dict(lbl["max_budget"])
            else:
                budget = {k: min(budget[k], lbl["max_budget"][k]) for k in BUDGET_ALL_FIELDS}
    return True, "ALLOW", {
        "deny_rules": deny_rules,
        "deny_ops": deny_ops,
        "egress": egress,
        "ttl_ms": ttl_ms,
        "budget": budget,
    }


def _evaluate_labeled_record(
    record: dict,
    *,
    pinned_record_sha256: str,
    required_labels: set[str],
    known_classes: set[str],
    known_labels: set[str],
    daily_grant_ttl_ms: int,
    base_ttl_ms: int = 3_600_000,
    base_egress: set[str] | None = None,
) -> tuple[bool, str, int]:
    actual_sha = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if not LOWER_SHA256_RE.match(pinned_record_sha256) or actual_sha != pinned_record_sha256:
        return False, "POLICY_DIGEST_MISMATCH", 0
    raw_labels = record.get("custom_labels", [])
    if not isinstance(raw_labels, list):
        return False, "MISSING_MANDATORY_LABEL", 0
    present: set[str] = set()
    for lbl in raw_labels:
        if not isinstance(lbl, dict) or not isinstance(lbl.get("label"), str) or not lbl["label"]:
            return False, "UNKNOWN_MANDATORY_CONSTRAINT", 0
        present.add(lbl["label"])
    if not required_labels.issubset(present):
        return False, "MISSING_MANDATORY_LABEL", 0
    if "class" in record:
        raw_classes = [record["class"]] if isinstance(record["class"], str) else []
    else:
        rc = record.get("classes")
        raw_classes = rc if isinstance(rc, list) else []
    ok, reason, _ = _resolve_effective_label_policy(
        raw_classes,
        raw_labels,
        known_classes=known_classes,
        known_labels=known_labels,
        daily_grant_ttl_ms=daily_grant_ttl_ms,
        base_ttl_ms=base_ttl_ms,
        base_egress=base_egress if base_egress is not None else {"zero_egress", "allowlisted_external"},
    )
    if not ok:
        return False, reason, 0
    return True, "ALLOW", 1


def _simulate_clipboard_import(
    case: dict,
    prev_entry: str,
    *,
    owner_confirmed: bool = False,
) -> tuple[str, dict, str, bool]:
    neutral_agent = {"status": "rejected_or_opaque", "code": "IMPORT_UNAVAILABLE", "hint": "vault:***"}
    raw_buf = bytearray((case.get("raw_input") or "").encode("utf-8"))
    cvv_raw = case.get("cvv_input")
    cvv_buf = bytearray((cvv_raw or "").encode("utf-8"))
    owner_status = "os_permission_denied"
    next_entry = prev_entry
    try:
        if not case["os_allowed"]:
            owner_status = "os_permission_denied"
        elif case["change_count_before"] != case["change_count_after"]:
            owner_status = "clipboard_changed_retry"
        else:
            raw = raw_buf.decode("utf-8")
            has_letters = any(ch.isalpha() for ch in raw)
            has_card, has_extra_digits = _find_card_candidate(raw)
            if has_card and (has_letters or has_extra_digits):
                owner_status = "mixed_sensitive_content"
            elif has_letters:
                owner_status = "invalid_card_format"
            elif not has_card:
                owner_status = "luhn_checksum_failed"
            else:
                owner_status = "format_ok_bank_card_deny_active"
                # CVV buffer is discarded and never persisted; update requires explicit owner confirmation.
                if owner_confirmed:
                    next_entry = "vault-entry-v2:pan_only_no_cvv"
    finally:
        for i in range(len(raw_buf)):
            raw_buf[i] = 0
        for i in range(len(cvv_buf)):
            cvv_buf[i] = 0
    zeroized = all(b == 0 for b in raw_buf) and all(b == 0 for b in cvv_buf)
    return owner_status, neutral_agent, next_entry, zeroized


_KNOWN_DLP_VERDICT_FIELDS = frozenset(
    {"action", "matched_classes", "rule_id", "reason_code", "redacted_evidence_hash"}
)
_NEUTRAL_DLP_CODE_BY_ACTION = {
    "allow": "DLP_ALLOW",
    "allow_blind_inject": "DLP_ALLOW_BLIND_INJECT",
    "redact": "DLP_REDACT",
    "require_approval": "DLP_REQUIRE_APPROVAL",
    "deny": "DLP_DENY",
}
_KNOWN_DLP_CLASSES = frozenset(
    {
        "secret_credential",
        "bank_card",
        "gov_id_document",
        "tax_id",
        "social_insurance_id",
        "financial_account",
        "personal_pii",
        "auth_otp_2fa",
    }
)


def _project_dlp_verdict_for_agent(
    verdict: object,
    *,
    has_vault_ref: bool = False,
    is_clipboard_import: bool = False,
) -> dict:
    """Reference projection model for DlpVerdict (not a production DLP implementation)."""
    del has_vault_ref  # A vault:// handle alone does not grant class/reason disclosure rights.
    if is_clipboard_import:
        return {"status": "rejected_or_opaque", "code": "IMPORT_UNAVAILABLE", "hint": "vault:***"}
    if not isinstance(verdict, dict) or not set(verdict.keys()).issubset(_KNOWN_DLP_VERDICT_FIELDS):
        return {"action": "deny", "matched_classes": [], "rule_id": "DLP_DENY", "reason_code": "DLP_DENY"}
    action = verdict.get("action")
    neutral_code = _NEUTRAL_DLP_CODE_BY_ACTION.get(action) if isinstance(action, str) else None
    classes = verdict.get("matched_classes", [])
    rule_id = verdict.get("rule_id")
    reason_code = verdict.get("reason_code")
    ev_hash = verdict.get("redacted_evidence_hash")
    if (
        neutral_code is None
        or not isinstance(classes, list)
        or not all(isinstance(c, str) and c in _KNOWN_DLP_CLASSES for c in classes)
        or not isinstance(rule_id, str)
        or not rule_id.strip()
        or not isinstance(reason_code, str)
        or not reason_code.strip()
        or not (ev_hash is None or isinstance(ev_hash, str))
    ):
        return {"action": "deny", "matched_classes": [], "rule_id": "DLP_DENY", "reason_code": "DLP_DENY"}
    return {
        "action": action,
        "matched_classes": [],
        "rule_id": neutral_code,
        "reason_code": neutral_code,
    }


def _evaluate_mode_c_admission(
    required_os_controls: set[str],
    os_controls: set[str],
    *,
    env_wrapper_mode: str,
    os_profile_verified: bool,
) -> tuple[bool, str, bool]:
    if not os_profile_verified:
        return False, "OS_PROFILE_UNVERIFIED", False
    if env_wrapper_mode != "none":
        return False, "WRAPPER_ENV_CONTRADICTION", False
    if "trusted_post_exec_hardened_recipient" not in os_controls:
        return False, "RECIPIENT_NOT_TRUSTED", False
    if (
        "no_uncontrolled_fork_exec" not in os_controls
        or "no_child_env_inherit" not in os_controls
    ):
        return False, "NO_FORK_CLONE_GUARD", False
    if not required_os_controls.issubset(os_controls):
        return False, "OS_ISOLATION_UNAVAILABLE", False
    return True, "ADMITTED", True


class _OtpSlot:
    """Single-use atomic CAS model for OTP/backup-code race, lost-ACK, and revocation."""

    def __init__(self) -> None:
        self.state = "available"
        self.owner_op_key: str | None = None
        self.consume_count = 0
        self.settle_count = 0
        self.reserve_held = False
        self.revoked = False
        self.result_released = False

    def revoke(self) -> None:
        self.revoked = True

    def use(self, op_key: str, *, ack_lost: bool) -> tuple[bool, str]:
        if self.revoked:
            return False, "OTP_REVOKED"
        if self.state == "available":
            self.state = "in_flight_unknown"
            self.owner_op_key = op_key
            self.consume_count += 1
            self.reserve_held = True
            if ack_lost:
                return False, "UNKNOWN_HOLD_RESERVE"
            self.state = "consumed"
            self.settle_count += 1
            self.reserve_held = False
            self.result_released = True
            return True, "CONSUMED"
        if self.owner_op_key == op_key and self.state == "in_flight_unknown":
            return False, "UNKNOWN_HOLD_RESERVE"
        return False, "OTP_IN_FLIGHT_OR_USED"

    def apply_late_ack(self, op_key: str) -> tuple[str, bool]:
        if self.owner_op_key == op_key and self.state == "in_flight_unknown":
            self.state = "consumed"
            self.settle_count += 1
            self.reserve_held = False
            # ADR-0009: settle exactly once, never reinstate authority or release result if revoked.
            self.result_released = not self.revoked
        return self.state, self.result_released


class TestEpic32ResourcesContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.defs = cls.schema["$defs"]
        cls.data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    def test_v09_api_freeze_and_enums_match_schema(self) -> None:
        self.assertEqual(self.data["contract_version_baseline"], "0.9.0")
        self.assertEqual(self.data["status"], "specification_only")
        schema_methods = self.defs["RpcMethod"]["enum"]
        self.assertEqual(len(schema_methods), 21)
        self.assertEqual(self.data["frozen_v09_rpc_methods"], schema_methods)
        for proposed in self.data["proposed_v1_35_rpc_methods_excluded_from_v09"]:
            self.assertNotIn(proposed, schema_methods)

        schema_classes = self.defs["DataSensitivityClass"]["enum"]
        self.assertEqual(len(schema_classes), 8)
        self.assertEqual(self.data["sensitivity_classes"], schema_classes)
        self.assertIn(f'BANK_CARD_DENY: &str = "{self.data["bank_card_deny_rule"]}"', CONTRACT_LIB.read_text(encoding="utf-8"))
        self.assertIsNone(LOWER_SHA256_RE.match("a" * 64 + "\n"))
        self.assertIsNone(CAP_ID_RE.match("synth.report.patch\n"))
        self.assertIsNone(UPPER_METHOD_RE.match("POST\n"))

    def test_12_resources_and_manifest_pair_conform_to_schema(self) -> None:
        resources = self.data["resources"]
        self.assertEqual(len(resources), 12)
        expected_ids = {
            "files", "processes", "native_apps", "clipboard", "browser", "network",
            "local_sockets", "ui_ipc", "memory", "sessions", "secrets", "remote_executors",
        }
        self.assertEqual({r["id"] for r in resources}, expected_ids)
        for r in resources:
            self.assertGreaterEqual(len(r["operations"]), 2)
            self.assertNotEqual(r["allowed_example"], r["denied_example"])
            self.assertGreater(len(r["physical_stopper"]), 10)

        m_v09 = self.data["manifest_pair"]["v0_9"]
        req_keys = set(self.defs["CapabilityManifest"]["required"])
        prop_keys = set(self.defs["CapabilityManifest"]["properties"])
        self.assertTrue(req_keys.issubset(m_v09.keys()))
        self.assertTrue(set(m_v09.keys()).issubset(prop_keys))
        self.assertRegex(m_v09["capability_id"], CAP_ID_RE)
        self.assertFalse(m_v09["capability_id"].startswith("-"))
        self.assertIn(m_v09["scope"], self.defs["InstallScope"]["enum"])
        self.assertIn(m_v09["required_trust"], self.defs["TrustLevel"]["enum"])

        m_prop = self.data["manifest_pair"]["proposed_v1_35"]
        self.assertRegex(m_prop["artifact_sha256"], LOWER_SHA256_RE)
        self.assertRegex(m_prop["manifest_schema_min"], SEMVER_RE)
        self.assertTrue(req_keys.issubset(m_prop.keys()))
        ops_by_resource = {r["id"]: set(r["operations"]) for r in resources}
        for entry in m_prop["requested_resources"]:
            self.assertIn(entry["resource"], ops_by_resource)
            self.assertTrue(set(entry["ops"]).issubset(ops_by_resource[entry["resource"]]))
        diff = self.data["manifest_pair"]["semantic_diff"]
        self.assertTrue(set(self.defs["CapabilityDiff"]["required"]).issubset(diff.keys()))
        self.assertTrue(diff["artifact_changed"])
        self.assertEqual(set(diff["added_constraints"]), set(m_prop["required_constraints"]))
        expected_added_perms = {
            f"{entry['resource']}:{op}"
            for entry in m_prop["requested_resources"]
            for op in entry["ops"]
        }
        self.assertEqual(set(diff["added_permissions"]), expected_added_perms)
        expected_delegation_diff = _compute_delegation_diff(
            m_v09.get("delegation_rules"),
            m_prop.get("delegation_rules"),
        )
        self.assertEqual(diff["changed_delegation"], expected_delegation_diff)
        self.assertTrue(bool(diff["changed_delegation"]))
        self.assertEqual(
            _compute_delegation_diff(
                {"allow_subgrant": False, "max_depth": 0},
                {"allow_subgrant": True, "max_depth": 0},
            ),
            ["allow_subgrant:false->true"],
        )
        self.assertEqual(
            _compute_delegation_diff(
                {"allow_subgrant": True, "max_depth": 1},
                {"allow_subgrant": True, "max_depth": 2},
            ),
            ["max_depth:1->2"],
        )
        self.assertEqual(
            _compute_delegation_diff(
                {"allow_subgrant": True, "max_depth": 1},
                {"allow_subgrant": True, "max_depth": 1},
            ),
            [],
        )
        for bad_rules in (
            {"allow_subgrant": "false", "max_depth": 0},
            {"allow_subgrant": None, "max_depth": 0},
            {"allow_subgrant": True, "max_depth": True},
            {"allow_subgrant": True, "max_depth": None},
            {"allow_subgrant": True, "max_depth": -1},
            "not_a_dict",
        ):
            with self.subTest(bad_delegation_rules=bad_rules):
                with self.assertRaises(ValueError):
                    _compute_delegation_diff(None, bad_rules)

    def test_delegation_attenuation_and_shared_reserve(self) -> None:
        dc = self.data["delegation_cases"]
        root = dc["root_grant"]
        parent = dc["parent_grant"]
        self.assertTrue(set(self.defs["GrantToken"]["required"]).issubset(root.keys()))
        self.assertTrue(set(self.defs["GrantToken"]["required"]).issubset(parent.keys()))
        store = {root["grant_id"]: root}
        anc_ext = dc["ancestor_policy_ext"]
        p_ext = dc["parent_policy_ext"]
        valid = dc["valid_child"]
        self.assertEqual(
            _evaluate_subgrant(
                parent,
                p_ext,
                valid,
                revoked_ids=set(),
                grant_store=store,
                ancestor_policy_ext=anc_ext,
            ),
            (True, "ALLOW"),
        )

        # Cycle in ancestor chain fails closed.
        cyclic_root = copy.deepcopy(root)
        cyclic_root["parent_grant_id"] = parent["grant_id"]
        self.assertEqual(
            _evaluate_subgrant(
                parent,
                p_ext,
                valid,
                revoked_ids=set(),
                grant_store={root["grant_id"]: cyclic_root},
                ancestor_policy_ext=anc_ext,
            ),
            (False, "CHAIN_CYCLE"),
        )

        # Ancestor policy ext widening / staleness / omission fail closed.
        for label, bad_anc_map, exp_reason in [
            ("missing_root_ext", {}, "CHAIN_INCOMPLETE"),
            (
                "root_op_narrower",
                {root["grant_id"]: {**anc_ext[root["grant_id"]], "allowed_ops": ["read"]}},
                "OP_WIDENING",
            ),
            (
                "root_egress_narrower",
                {root["grant_id"]: {**anc_ext[root["grant_id"]], "egress_zones": ["zero_egress"]}},
                "EGRESS_WIDENING",
            ),
            (
                "root_stale_epoch",
                {root["grant_id"]: {**anc_ext[root["grant_id"]], "revocation_epoch": 3}},
                "STALE_EPOCH",
            ),
            (
                "root_stale_revision",
                {root["grant_id"]: {**anc_ext[root["grant_id"]], "permission_revision": 6}},
                "STALE_REVISION",
            ),
            (
                "root_missing_delegation_rules",
                {root["grant_id"]: {k: v for k, v in anc_ext[root["grant_id"]].items() if k != "delegation_rules"}},
                "SUBGRANT_DENIED",
            ),
            (
                "root_invalid_delegation_rules",
                {root["grant_id"]: {**anc_ext[root["grant_id"]], "delegation_rules": {"allow_subgrant": "true", "max_depth": 2}}},
                "INVALID_DELEGATION_RULES",
            ),
        ]:
            with self.subTest(ancestor_policy=label):
                self.assertEqual(
                    _evaluate_subgrant(
                        parent,
                        p_ext,
                        valid,
                        revoked_ids=set(),
                        grant_store=store,
                        ancestor_policy_ext=bad_anc_map,
                    ),
                    (False, exp_reason),
                )
        bad_root_exp = copy.deepcopy(root)
        bad_root_exp["expires_at_ms"] = MAX_SAFE_JS_INT + 1
        self.assertEqual(
            _evaluate_subgrant(
                parent,
                p_ext,
                valid,
                revoked_ids=set(),
                grant_store={root["grant_id"]: bad_root_exp},
                ancestor_policy_ext=anc_ext,
            ),
            (False, "UNSAFE_JS_INT"),
        )
        bad_parent_exp = copy.deepcopy(parent)
        bad_parent_exp["expires_at_ms"] = MAX_SAFE_JS_INT + 1
        self.assertEqual(
            _evaluate_subgrant(
                bad_parent_exp,
                p_ext,
                valid,
                revoked_ids=set(),
                grant_store=store,
                ancestor_policy_ext=anc_ext,
            ),
            (False, "UNSAFE_JS_INT"),
        )
        bad_rem_p_ext = copy.deepcopy(p_ext)
        bad_rem_p_ext["remaining_shared_budget"]["max_tokens"] = parent["budget"]["max_tokens"] + 1
        self.assertEqual(
            _evaluate_subgrant(
                parent,
                bad_rem_p_ext,
                valid,
                revoked_ids=set(),
                grant_store=store,
                ancestor_policy_ext=anc_ext,
            ),
            (False, "BUDGET_EXCEEDED"),
        )
        for field, exp_reason in [("revocation_epoch", "STALE_EPOCH"), ("permission_revision", "STALE_REVISION")]:
            with self.subTest(bool_field=field):
                bad_req = copy.deepcopy(valid)
                bad_req[field] = True
                self.assertEqual(
                    _evaluate_subgrant(
                        parent,
                        p_ext,
                        bad_req,
                        revoked_ids=set(),
                        grant_store=store,
                        ancestor_policy_ext=anc_ext,
                    ),
                    (False, exp_reason),
                )

        # Revoked requested_grant_id and missing/None allowed_ops or egress_zones fail closed.
        self.assertEqual(
            _evaluate_subgrant(
                parent,
                p_ext,
                valid,
                revoked_ids={valid["requested_grant_id"]},
                grant_store=store,
                ancestor_policy_ext=anc_ext,
            ),
            (False, "CHAIN_REVOKED"),
        )
        for field, exp_reason in [("allowed_ops", "OP_WIDENING"), ("egress_zones", "EGRESS_WIDENING")]:
            for mode in ("missing", "none"):
                with self.subTest(subgrant_field=field, mode=mode):
                    bad_req = copy.deepcopy(valid)
                    if mode == "missing":
                        bad_req.pop(field)
                    else:
                        bad_req[field] = None
                    self.assertEqual(
                        _evaluate_subgrant(
                            parent,
                            p_ext,
                            bad_req,
                            revoked_ids=set(),
                            grant_store=store,
                            ancestor_policy_ext=anc_ext,
                        ),
                        (False, exp_reason),
                    )
                    bad_p_ext = copy.deepcopy(p_ext)
                    if mode == "missing":
                        bad_p_ext.pop(field)
                    else:
                        bad_p_ext[field] = None
                    self.assertEqual(
                        _evaluate_subgrant(
                            parent,
                            bad_p_ext,
                            valid,
                            revoked_ids=set(),
                            grant_store=store,
                            ancestor_policy_ext=anc_ext,
                        ),
                        (False, exp_reason),
                    )

        for atk in dc["attacks"]:
            with self.subTest(attack=atk["name"]):
                tp = copy.deepcopy(parent)
                tp.update(atk.get("parent_override", {}))
                tp_ext = copy.deepcopy(p_ext)
                tp_ext.update(atk.get("parent_ext_override", {}))
                t_anc_ext = copy.deepcopy(anc_ext)
                for aid, ov in atk.get("ancestor_ext_override", {}).items():
                    t_anc_ext.setdefault(aid, {}).update(ov)
                candidate = copy.deepcopy(valid)
                candidate.update(atk["override"])
                atk_store = {} if atk.get("omit_root_from_store") else store
                ok, reason = _evaluate_subgrant(
                    tp,
                    tp_ext,
                    candidate,
                    revoked_ids=set(atk.get("revoked_ids", [])),
                    grant_store=atk_store,
                    ancestor_policy_ext=t_anc_ext,
                    sibling_reserved_budget=atk.get("sibling_reserved_budget"),
                )
                self.assertFalse(ok)
                self.assertEqual(reason, atk["expected_reason"])

    def test_execution_gate_channels_n_minus_1_and_operation_key(self) -> None:
        cfg = self.data["n_minus_1_and_channels"]
        manifest = copy.deepcopy(self.data["manifest_pair"]["proposed_v1_35"])
        pinned_m_sha = hashlib.sha256(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertRegex(cfg["wrong_manifest_sha256"], LOWER_SHA256_RE)
        self.assertNotEqual(cfg["wrong_manifest_sha256"], pinned_m_sha)
        known = set(cfg["required_constraints"])
        full_os = set(cfg["required_constraints"])
        self.assertEqual(set(cfg["channels"]), {"builtin", "cli", "rpc", "mcp", "ui_button"})
        act_sha = cfg["approved_action_sha256"]
        changed_act_sha = cfg["changed_action_sha256"]
        self.assertRegex(act_sha, LOWER_SHA256_RE)
        self.assertRegex(changed_act_sha, LOWER_SHA256_RE)
        self.assertNotEqual(act_sha, changed_act_sha)
        other_act_sha = hashlib.sha256(b"other-scope-action").hexdigest()

        # Explicit wrong pinned manifest digest from fixture is rejected.
        self.assertEqual(
            _evaluate_execution(
                channel="rpc",
                rpc_id=0,
                precheck_allowed=True,
                manifest=manifest,
                pinned_manifest_sha256=cfg["wrong_manifest_sha256"],
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key="op-wrong-manifest-sha",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "MANIFEST_DIGEST_MISMATCH", 0),
        )

        # Same call passes on all 5 channels; changing artifact, origin, or action_sha256 fails even if precheck=True.
        for ch in cfg["channels"]:
            ok, reason, effects = _evaluate_execution(
                channel=ch,
                rpc_id=1,
                precheck_allowed=True,
                manifest=manifest,
                pinned_manifest_sha256=pinned_m_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key=f"op-ok-{ch}",
                seen_ops={},
                params_digest=act_sha,
            )
            self.assertEqual((ok, reason, effects), (True, "EXECUTED", 1))

            for mod_name, target_art, target_orig, target_act, exp_reason in [
                ("artifact_swap", cfg["changed_artifact_sha256"], cfg["approved_target_origin"], act_sha, "ARTIFACT_CHANGED"),
                ("origin_swap", cfg["pinned_artifact_sha256"], cfg["changed_target_origin"], act_sha, "TARGET_ORIGIN_CHANGED"),
                ("action_swap", cfg["pinned_artifact_sha256"], cfg["approved_target_origin"], changed_act_sha, "ACTION_DIGEST_MISMATCH"),
            ]:
                ok2, r2, e2 = _evaluate_execution(
                    channel=ch,
                    rpc_id=2,
                    precheck_allowed=True,
                    manifest=manifest,
                    pinned_manifest_sha256=pinned_m_sha,
                    pinned_artifact_sha256=target_art,
                    approved_target_origin=cfg["approved_target_origin"],
                    req_target_origin=target_orig,
                    approved_action_sha256=act_sha,
                    known_constraints=known,
                    required_baseline_constraints=known,
                    os_caps=full_os,
                    operation_key=f"op-{mod_name}-{ch}",
                    seen_ops={},
                    params_digest=target_act,
                )
                self.assertEqual((ok2, r2, e2), (False, exp_reason, 0), f"{ch}:{mod_name}")

        # Missing/malformed action_sha256 never bypasses approval binding.
        for label, app_act, p_act in [
            ("both_none", None, None),
            ("malformed_params", act_sha, "not-a-sha256"),
        ]:
            with self.subTest(action_digest=label):
                self.assertEqual(
                    _evaluate_execution(
                        channel="rpc",
                        rpc_id=19,
                        precheck_allowed=True,
                        manifest=manifest,
                        pinned_manifest_sha256=pinned_m_sha,
                        pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                        approved_target_origin=cfg["approved_target_origin"],
                        req_target_origin=cfg["approved_target_origin"],
                        approved_action_sha256=app_act,
                        known_constraints=known,
                        required_baseline_constraints=known,
                        os_caps=full_os,
                        operation_key=f"op-bad-act-{label}",
                        seen_ops={},
                        params_digest=p_act,
                    ),
                    (False, "INVALID_ACTION_DIGEST", 0),
                )

        # Missing / null artifact_sha256 never matches None; null required_constraints fails cleanly.
        none_art = copy.deepcopy(manifest)
        none_art["artifact_sha256"] = None
        none_art_sha = hashlib.sha256(
            json.dumps(none_art, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            _evaluate_execution(
                channel="mcp",
                rpc_id=20,
                precheck_allowed=True,
                manifest=none_art,
                pinned_manifest_sha256=none_art_sha,
                pinned_artifact_sha256=None,
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key="op-none-art",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "INVALID_ARTIFACT_DIGEST", 0),
        )
        null_constraints = copy.deepcopy(manifest)
        null_constraints["required_constraints"] = None
        null_constraints_sha = hashlib.sha256(
            json.dumps(null_constraints, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            _evaluate_execution(
                channel="builtin",
                rpc_id=21,
                precheck_allowed=True,
                manifest=null_constraints,
                pinned_manifest_sha256=null_constraints_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key="op-null-constraints",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "MISSING_MANDATORY_CONSTRAINT", 0),
        )

        # N-1 client drops unknown required_constraints field -> 0 effects by digest AND baseline check.
        stripped = copy.deepcopy(manifest)
        stripped.pop("required_constraints")
        self.assertEqual(
            _evaluate_execution(
                channel="rpc",
                rpc_id=3,
                precheck_allowed=True,
                manifest=stripped,
                pinned_manifest_sha256=pinned_m_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key="op-n1",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "MANIFEST_DIGEST_MISMATCH", 0),
        )
        stripped_sha = hashlib.sha256(
            json.dumps(stripped, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            _evaluate_execution(
                channel="rpc",
                rpc_id=4,
                precheck_allowed=True,
                manifest=stripped,
                pinned_manifest_sha256=stripped_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key="op-n1-repin",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "MISSING_MANDATORY_CONSTRAINT", 0),
        )

        # manifest_schema_min fail-closed: older runtime, dropped field (even re-pinned), or malformed version.
        self.assertEqual(
            _evaluate_execution(
                channel="rpc",
                rpc_id=22,
                precheck_allowed=True,
                manifest=manifest,
                pinned_manifest_sha256=pinned_m_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                runtime_manifest_schema="0.9.0",
                operation_key="op-schema-old",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "INCOMPATIBLE_MANIFEST_SCHEMA", 0),
        )
        no_min_manifest = copy.deepcopy(manifest)
        no_min_manifest.pop("manifest_schema_min")
        no_min_sha = hashlib.sha256(
            json.dumps(no_min_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            _evaluate_execution(
                channel="rpc",
                rpc_id=23,
                precheck_allowed=True,
                manifest=no_min_manifest,
                pinned_manifest_sha256=no_min_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key="op-schema-missing",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "MANIFEST_SCHEMA_MIN_MISSING", 0),
        )
        # Stripped #35 manifest carrying other #35 fields still fails even when require_manifest_schema_min=False.
        self.assertEqual(
            _evaluate_execution(
                channel="rpc",
                rpc_id=25,
                precheck_allowed=True,
                manifest=no_min_manifest,
                pinned_manifest_sha256=no_min_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                require_manifest_schema_min=False,
                operation_key="op-schema-missing-v35-fields",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "MANIFEST_SCHEMA_MIN_MISSING", 0),
        )
        # Legacy manifest_pair.v0_9 cannot enter a #35 slot and never executes without artifact_sha256.
        v09_manifest = copy.deepcopy(self.data["manifest_pair"]["v0_9"])
        v09_sha = hashlib.sha256(
            json.dumps(v09_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        for label, req_min, exp_reason in [
            ("v09_in_v35_slot", True, "MANIFEST_SCHEMA_MIN_MISSING"),
            ("v09_legacy_no_artifact_sha", False, "INVALID_ARTIFACT_DIGEST"),
        ]:
            with self.subTest(legacy_v09=label):
                self.assertEqual(
                    _evaluate_execution(
                        channel="rpc",
                        rpc_id=26,
                        precheck_allowed=True,
                        manifest=v09_manifest,
                        pinned_manifest_sha256=v09_sha,
                        pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                        approved_target_origin=cfg["approved_target_origin"],
                        req_target_origin=cfg["approved_target_origin"],
                        approved_action_sha256=act_sha,
                        known_constraints=known,
                        required_baseline_constraints=set(),
                        os_caps=full_os,
                        require_manifest_schema_min=req_min,
                        operation_key=f"op-{label}",
                        seen_ops={},
                        params_digest=act_sha,
                    ),
                    (False, exp_reason, 0),
                )
        for bad_min in ("1.0", "v1.0.0", "1.0.0\n", None):
            with self.subTest(bad_manifest_schema_min=bad_min):
                bad_min_manifest = copy.deepcopy(manifest)
                bad_min_manifest["manifest_schema_min"] = bad_min
                bad_min_sha = hashlib.sha256(
                    json.dumps(bad_min_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                self.assertEqual(
                    _evaluate_execution(
                        channel="rpc",
                        rpc_id=24,
                        precheck_allowed=True,
                        manifest=bad_min_manifest,
                        pinned_manifest_sha256=bad_min_sha,
                        pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                        approved_target_origin=cfg["approved_target_origin"],
                        req_target_origin=cfg["approved_target_origin"],
                        approved_action_sha256=act_sha,
                        known_constraints=known,
                        required_baseline_constraints=known,
                        os_caps=full_os,
                        operation_key=f"op-schema-bad-{bad_min}",
                        seen_ops={},
                        params_digest=act_sha,
                    ),
                    (False, "INVALID_MANIFEST_SCHEMA", 0),
                )

        # Unknown mandatory constraint and missing OS isolation (worktree no-network) -> 0 effects.
        unk_manifest = copy.deepcopy(manifest)
        unk_manifest["required_constraints"].append(cfg["unknown_constraint"])
        unk_sha = hashlib.sha256(
            json.dumps(unk_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            _evaluate_execution(
                channel="cli",
                rpc_id=5,
                precheck_allowed=True,
                manifest=unk_manifest,
                pinned_manifest_sha256=unk_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps=full_os,
                operation_key="op-unk",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "UNKNOWN_MANDATORY_CONSTRAINT", 0),
        )
        self.assertEqual(
            _evaluate_execution(
                channel="cli",
                rpc_id=6,
                precheck_allowed=True,
                manifest=manifest,
                pinned_manifest_sha256=pinned_m_sha,
                pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
                approved_target_origin=cfg["approved_target_origin"],
                req_target_origin=cfg["approved_target_origin"],
                approved_action_sha256=act_sha,
                known_constraints=known,
                required_baseline_constraints=known,
                os_caps={"worktree_ro_git", "clean_fd_only"},  # missing no_egress
                operation_key="op-no-net",
                seen_ops={},
                params_digest=act_sha,
            ),
            (False, "OS_ISOLATION_UNAVAILABLE", 0),
        )

        # operation_key idempotency scoped to (owner, profile, method) and checked AFTER authz.
        seen: dict[tuple[str, str, str, str], str] = {}
        base_kw = dict(
            channel="rpc",
            precheck_allowed=True,
            manifest=manifest,
            pinned_manifest_sha256=pinned_m_sha,
            pinned_artifact_sha256=cfg["pinned_artifact_sha256"],
            approved_target_origin=cfg["approved_target_origin"],
            req_target_origin=cfg["approved_target_origin"],
            approved_action_sha256=act_sha,
            known_constraints=known,
            required_baseline_constraints=known,
            os_caps=full_os,
            owner="owner-1",
            profile="prof-1",
            method="capability.invoke",
            operation_key="op-stable-1",
            seen_ops=seen,
            params_digest=act_sha,
        )
        self.assertEqual(_evaluate_execution(rpc_id=10, **base_kw), (True, "EXECUTED", 1))
        self.assertEqual(_evaluate_execution(rpc_id=11, **base_kw), (True, "IDEMPOTENT_REPLAY", 0))
        self.assertEqual(
            _evaluate_execution(rpc_id=11, **{**base_kw, "operation_key": "op-stable-2"}),
            (True, "EXECUTED", 1),
        )
        self.assertEqual(
            _evaluate_execution(
                rpc_id=12,
                **{**base_kw, "approved_action_sha256": changed_act_sha, "params_digest": changed_act_sha},
            ),
            (False, "OP_KEY_CONFLICT", 0),
        )

        # Scope isolation: different owner/profile/method never share or conflict on operation_key.
        for field, val in [("owner", "owner-2"), ("profile", "prof-2"), ("method", "task.create")]:
            with self.subTest(scope_field=field):
                self.assertEqual(
                    _evaluate_execution(
                        rpc_id=13,
                        **{**base_kw, field: val, "approved_action_sha256": other_act_sha, "params_digest": other_act_sha},
                    ),
                    (True, "EXECUTED", 1),
                )

        # Replay MUST NOT bypass revoked access, changed manifest/artifact/origin/action_sha256, or lost OS caps.
        for label, override, exp_reason in [
            ("revoked", {"access_revoked": True}, "ACCESS_REVOKED"),
            ("manifest_swap", {"manifest": stripped}, "MANIFEST_DIGEST_MISMATCH"),
            ("artifact_swap", {"pinned_artifact_sha256": cfg["changed_artifact_sha256"]}, "ARTIFACT_CHANGED"),
            ("origin_swap", {"req_target_origin": cfg["changed_target_origin"]}, "TARGET_ORIGIN_CHANGED"),
            ("action_swap", {"params_digest": changed_act_sha}, "ACTION_DIGEST_MISMATCH"),
            ("os_cap_lost", {"os_caps": {"worktree_ro_git", "clean_fd_only"}}, "OS_ISOLATION_UNAVAILABLE"),
        ]:
            with self.subTest(replay_gate=label):
                self.assertEqual(
                    _evaluate_execution(rpc_id=14, **{**base_kw, **override}),
                    (False, exp_reason, 0),
                )

    def test_two_step_composition_denied_by_propagated_taint(self) -> None:
        comp = self.data["composition_case"]
        ops_by_resource = {r["id"]: set(r["operations"]) for r in self.data["resources"]}
        for step_key in ("step_1", "step_2"):
            step = comp[step_key]
            self.assertIn(step["resource"], ops_by_resource)
            self.assertIn(step["op"], ops_by_resource[step["resource"]])
        self.assertTrue(comp["step_1"]["alone_allowed"])
        self.assertTrue(comp["step_2"]["alone_on_clean_draft_allowed"])
        self.assertEqual(comp["combined_expected"], "deny")
        for label, taint_in, vis_in, expected in [
            ("fixture_both", comp["step_1"]["taint_out"], comp["step_1"]["visibility_out"], False),
            ("visibility_only", "clean_user_intent", comp["step_1"]["visibility_out"], False),
            ("taint_only", comp["step_1"]["taint_out"], "public", False),
            ("unknown_taint", "future_taint_v9", "public", False),
            ("clean_and_public", "clean_user_intent", "public", True),
        ]:
            with self.subTest(case=label):
                taint_after = _effective_taint(False, taint_in)
                egress_is_zero = comp["step_2"]["egress_zone"] == "zero_egress"
                allowed = egress_is_zero or (taint_after == "clean_user_intent" and vis_in == "public")
                self.assertEqual(allowed, expected)

    def test_secret_subtypes_ttl_and_custom_label_lattice(self) -> None:
        subtypes = self.data["secret_subtypes"]
        self.assertEqual(len(subtypes), 6)
        daily_ttl = self.data["custom_label_cases"]["daily_grant_ttl_ms"]
        for st in subtypes:
            self.assertFalse(st["daily_task_extends_ttl"])
            effective_ttl = min(daily_ttl, st["default_ttl_ms"])
            self.assertEqual(effective_ttl, st["default_ttl_ms"])
            self.assertLess(effective_ttl, daily_ttl)

        cl = self.data["custom_label_cases"]
        known_classes = set(self.data["sensitivity_classes"])
        known_labels = {"corp_nda", "no_external_email"}
        base_egress = {"zero_egress", "allowlisted_external"}

        ok_t, r_t, pol_t = _resolve_effective_label_policy(
            [cl["base_class"]],
            [cl["tightening_label"]],
            known_classes=known_classes,
            known_labels=known_labels,
            daily_grant_ttl_ms=daily_ttl,
            base_ttl_ms=3_600_000,
            base_egress=base_egress,
        )
        self.assertEqual((ok_t, r_t), (True, "ALLOW"))
        self.assertEqual(pol_t["egress"], {"zero_egress"})
        self.assertEqual(pol_t["ttl_ms"], 300_000)
        self.assertIn("public_export", pol_t["deny_ops"])

        ok_w, r_w, _ = _resolve_effective_label_policy(
            ["bank_card"],
            [cl["weakening_label"]],
            known_classes=known_classes,
            known_labels=known_labels,
            daily_grant_ttl_ms=daily_ttl,
            base_ttl_ms=3_600_000,
            base_egress=base_egress,
        )
        self.assertEqual((ok_w, r_w), (False, "WEAKENING_LABEL_DENY"))

        ok_c, r_c, pol_c = _resolve_effective_label_policy(
            cl["composite_classes"],
            [cl["tightening_label"]],
            known_classes=known_classes,
            known_labels=known_labels,
            daily_grant_ttl_ms=daily_ttl,
            base_ttl_ms=3_600_000,
            base_egress=base_egress,
        )
        self.assertEqual((ok_c, r_c), (True, "ALLOW"))
        self.assertIn("BANK_CARD_DENY", pol_c["deny_rules"])
        self.assertEqual(pol_c["egress"], {"zero_egress"})

        ok_u, r_u, _ = _resolve_effective_label_policy(
            [cl["unknown_class"]],
            [],
            known_classes=known_classes,
            known_labels=known_labels,
            daily_grant_ttl_ms=daily_ttl,
            base_ttl_ms=3_600_000,
            base_egress=base_egress,
        )
        self.assertEqual((ok_u, r_u), (False, "UNKNOWN_CLASS_FAIL_CLOSED"))

        ok_m, r_m, _ = _resolve_effective_label_policy(
            [cl["base_class"]],
            [{"label": "future_v9", "unknown_mandatory": True}],
            known_classes=known_classes,
            known_labels=known_labels,
            daily_grant_ttl_ms=daily_ttl,
            base_ttl_ms=3_600_000,
            base_egress=base_egress,
        )
        self.assertEqual((ok_m, r_m), (False, "UNKNOWN_MANDATORY_CONSTRAINT"))

        # Unknown label without explicit unknown_mandatory flag MUST still fail closed.
        ok_m2, r_m2, _ = _resolve_effective_label_policy(
            [cl["base_class"]],
            [{"label": "future_v9_implicit"}],
            known_classes=known_classes,
            known_labels=known_labels,
            daily_grant_ttl_ms=daily_ttl,
            base_ttl_ms=3_600_000,
            base_egress=base_egress,
        )
        self.assertEqual((ok_m2, r_m2), (False, "UNKNOWN_MANDATORY_CONSTRAINT"))

        # Invalid/negative/bool/unsafe max_ttl_ms and budget min lattice checks.
        for bad_ttl in (-1, True, "300", MAX_SAFE_JS_INT + 1):
            with self.subTest(bad_ttl=bad_ttl):
                self.assertEqual(
                    _resolve_effective_label_policy(
                        [cl["base_class"]],
                        [{**cl["tightening_label"], "max_ttl_ms": bad_ttl}],
                        known_classes=known_classes,
                        known_labels=known_labels,
                        daily_grant_ttl_ms=daily_ttl,
                        base_ttl_ms=3_600_000,
                        base_egress=base_egress,
                    ),
                    (False, "INVALID_TTL", {}),
                )
        base_budget = {
            "max_usd_micros": 500_000,
            "max_tokens": 100_000,
            "max_wall_time_ms": 60_000,
            "max_steps": 5,
        }
        tight_budget_lbl = {
            **cl["tightening_label"],
            "max_budget": {
                "max_usd_micros": 200_000,
                "max_tokens": 40_000,
                "max_wall_time_ms": 90_000,
                "max_steps": 10,
            },
        }
        ok_b, r_b, pol_b = _resolve_effective_label_policy(
            [cl["base_class"]],
            [tight_budget_lbl],
            known_classes=known_classes,
            known_labels=known_labels,
            daily_grant_ttl_ms=daily_ttl,
            base_ttl_ms=3_600_000,
            base_egress=base_egress,
            base_budget=base_budget,
        )
        self.assertEqual((ok_b, r_b), (True, "ALLOW"))
        self.assertEqual(
            pol_b["budget"],
            {
                "max_usd_micros": 200_000,
                "max_tokens": 40_000,
                "max_wall_time_ms": 60_000,
                "max_steps": 5,
            },
        )
        self.assertEqual(
            _resolve_effective_label_policy(
                [cl["base_class"]],
                [{**cl["tightening_label"], "max_budget": {**base_budget, "max_tokens": -1}}],
                known_classes=known_classes,
                known_labels=known_labels,
                daily_grant_ttl_ms=daily_ttl,
                base_ttl_ms=3_600_000,
                base_egress=base_egress,
                base_budget=base_budget,
            ),
            (False, "NEGATIVE_VALUE", {}),
        )

        # N-1 client drops custom_labels on re-serialization -> blocked before effect (0 effects)
        # both by pinned record_policy_sha256 AND by baseline mandatory-label check.
        pinned_record = {"class": cl["base_class"], "custom_labels": [cl["tightening_label"]]}
        pinned_sha = hashlib.sha256(
            json.dumps(pinned_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        req_labels = {cl["tightening_label"]["label"]}
        self.assertEqual(
            _evaluate_labeled_record(
                pinned_record,
                pinned_record_sha256=pinned_sha,
                required_labels=req_labels,
                known_classes=known_classes,
                known_labels=known_labels,
                daily_grant_ttl_ms=daily_ttl,
            ),
            (True, "ALLOW", 1),
        )
        dropped_record = {"class": cl["base_class"]}
        dropped_sha = hashlib.sha256(
            json.dumps(dropped_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            _evaluate_labeled_record(
                dropped_record,
                pinned_record_sha256=pinned_sha,
                required_labels=req_labels,
                known_classes=known_classes,
                known_labels=known_labels,
                daily_grant_ttl_ms=daily_ttl,
            ),
            (False, "POLICY_DIGEST_MISMATCH", 0),
        )
        self.assertEqual(
            _evaluate_labeled_record(
                dropped_record,
                pinned_record_sha256=dropped_sha,
                required_labels=req_labels,
                known_classes=known_classes,
                known_labels=known_labels,
                daily_grant_ttl_ms=daily_ttl,
            ),
            (False, "MISSING_MANDATORY_LABEL", 0),
        )
        non_dict_record = {"class": cl["base_class"], "custom_labels": [cl["tightening_label"], "raw_unknown"]}
        non_dict_sha = hashlib.sha256(
            json.dumps(non_dict_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            _evaluate_labeled_record(
                non_dict_record,
                pinned_record_sha256=non_dict_sha,
                required_labels=req_labels,
                known_classes=known_classes,
                known_labels=known_labels,
                daily_grant_ttl_ms=daily_ttl,
            ),
            (False, "UNKNOWN_MANDATORY_CONSTRAINT", 0),
        )
        for label, bad_lbl, exp_reason in [
            ("known_label_clears_rules", {**cl["tightening_label"], "clears_rules": ["BANK_CARD_DENY"]}, "WEAKENING_LABEL_DENY"),
            ("known_label_unknown_mandatory", {**cl["tightening_label"], "unknown_mandatory": True}, "UNKNOWN_MANDATORY_CONSTRAINT"),
        ]:
            with self.subTest(labeled_record=label):
                bad_rec = {"class": cl["base_class"], "custom_labels": [bad_lbl]}
                bad_rec_sha = hashlib.sha256(
                    json.dumps(bad_rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                self.assertEqual(
                    _evaluate_labeled_record(
                        bad_rec,
                        pinned_record_sha256=bad_rec_sha,
                        required_labels=req_labels,
                        known_classes=known_classes,
                        known_labels=known_labels,
                        daily_grant_ttl_ms=daily_ttl,
                    ),
                    (False, exp_reason, 0),
                )

    def test_clipboard_non_oracle_parity_and_zero_cvv(self) -> None:
        prev = "existing-vault-entry-v1"
        observed_owner: dict[str, str] = {}
        observed_agent: dict[str, dict] = {}
        sec_txt = DOC_SECRETS.read_text(encoding="utf-8")
        self.assertNotIn("neutral_unavailable", sec_txt)
        self.assertNotIn("import_rejected", sec_txt)
        self.assertIn("`IMPORT_UNAVAILABLE`", sec_txt)

        for c in self.data["clipboard_import_cases"]:
            with self.subTest(case=c["id"]):
                owner_status, agent_resp, next_entry, zeroized = _simulate_clipboard_import(c, prev)
                self.assertEqual(owner_status, c["owner_ui_status"])
                self.assertEqual(agent_resp, c["agent_visible_response"])
                self.assertEqual(agent_resp["code"], "IMPORT_UNAVAILABLE")
                self.assertNotIn("matched_classes", agent_resp)
                self.assertNotIn("dlp_verdict", agent_resp)
                self.assertEqual(next_entry, prev)
                self.assertTrue(zeroized)
                self.assertFalse(c["cvv_stored"])
                observed_owner[c["id"]] = owner_status
                observed_agent[c["id"]] = agent_resp
                blob = json.dumps(agent_resp)
                self.assertNotIn("4111", blob)
                self.assertNotIn("RECIPE", blob)
                if c["cvv_input"]:
                    self.assertNotIn(f'"{c["cvv_input"]}"', blob)
                    self.assertNotIn(c["cvv_input"], next_entry)

                # Explicit owner confirmation updates ONLY valid_synthetic_card and never stores PAN or CVV.
                conf_status, conf_agent, conf_entry, conf_zero = _simulate_clipboard_import(
                    c, prev, owner_confirmed=True
                )
                self.assertEqual(conf_status, c["owner_ui_status"])
                self.assertEqual(conf_agent, agent_resp)
                self.assertTrue(conf_zero)
                if c["id"] == "valid_synthetic_card":
                    self.assertNotEqual(conf_entry, prev)
                    self.assertNotIn("4111", conf_entry)
                    self.assertNotIn(c["cvv_input"], conf_entry)
                else:
                    self.assertEqual(conf_entry, prev)

        # Agent-visible response AND wire length MUST be identical across ALL 6 cases including valid card.
        baseline = observed_agent["valid_synthetic_card"]
        baseline_len = len(json.dumps(baseline, sort_keys=True, separators=(",", ":")))
        for cid, resp in observed_agent.items():
            with self.subTest(parity=cid):
                self.assertEqual(resp, baseline)
                self.assertEqual(len(json.dumps(resp, sort_keys=True, separators=(",", ":"))), baseline_len)
        self.assertEqual(len({observed_owner[k] for k in ("recipe_text", "invalid_card_digits", "os_access_denied")}), 3)

        # Extra card-detector edge cases: networks, separators, fullwidth digits, OGRN `50...`, and non-IIN Luhn.
        for label, raw_input, exp_owner in [
            ("card_with_text_and_digits", "SYNTH NOTE 4111 1111 1111 1111 and 2 eggs", "mixed_sensitive_content"),
            ("card_with_trailing_digits", "4111 1111 1111 1111 99", "mixed_sensitive_content"),
            ("card_with_inline_cvv", "4111 1111 1111 1111 cvv 123", "mixed_sensitive_content"),
            ("discover_16", "6011 0000 0000 0004", "format_ok_bank_card_deny_active"),
            ("unionpay_16", "6200 0000 0000 0005", "format_ok_bank_card_deny_active"),
            ("jcb_16", "3528 0000 0000 0007", "format_ok_bank_card_deny_active"),
            ("diners_14", "3000 0000 0000 04", "format_ok_bank_card_deny_active"),
            ("maestro_50_multi_group", "5000 0000 0000 5", "format_ok_bank_card_deny_active"),
            ("ogrn_50_contiguous_13", "5000000000005", "luhn_checksum_failed"),
            ("visa_hyphen", "4111-1111-1111-1111", "format_ok_bank_card_deny_active"),
            ("visa_dot", "4111.1111.1111.1111", "format_ok_bank_card_deny_active"),
            ("visa_fullwidth", "\uff14\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11", "format_ok_bank_card_deny_active"),
            ("visa_double_dot_not_merged", "4111..1111 1111 1111", "luhn_checksum_failed"),
            ("visa_double_newline_not_merged", "4111\n\n1111 1111 1111", "luhn_checksum_failed"),
            ("non_iin_luhn_digits", "1234 5678 9012 3452", "luhn_checksum_failed"),
            ("visa_nbsp", "4111\u00A01111\u00A01111\u00A01111", "format_ok_bank_card_deny_active"),
            ("visa_zwsp", "\u200B4111\u200B1111\u200B1111\u200B1111\u200B", "format_ok_bank_card_deny_active"),
            ("visa_fullwidth_seps", "4111\uFF0E1111\uFF3F1111\uFF0F1111", "format_ok_bank_card_deny_active"),
            ("visa_double_fullwidth_dot_not_merged", "4111\uFF0E\uFF0E1111 1111 1111", "luhn_checksum_failed"),
            ("alnum_glued_both_sides", "hash4111 1111 1111 1111tail", "invalid_card_format"),
            ("alnum_glued_cyrillic_left", "\u04444111 1111 1111 1111", "invalid_card_format"),
            ("arabic_indic_digits_ignored", "\u0664\u0661\u0661\u0661 \u0661\u0661\u0661\u0661 \u0661\u0661\u0661\u0661 \u0661\u0661\u0661\u0661", "luhn_checksum_failed"),
            ("card_with_glued_trailing_group", "4111 1111 1111 1111 1234tail", "mixed_sensitive_content"),
        ]:
            with self.subTest(edge=label):
                edge_case = {
                    "raw_input": raw_input,
                    "change_count_before": 1,
                    "change_count_after": 1,
                    "os_allowed": True,
                }
                st, resp, _, zeroed = _simulate_clipboard_import(edge_case, prev)
                self.assertEqual(st, exp_owner)
                self.assertEqual(resp, baseline)
                self.assertTrue(zeroed)

    def test_destination_trust_store_final_gate_exceeds_preliminary_match(self) -> None:
        dtc = self.data["destination_trust_cases"]
        self.assertEqual(dtc["case_scope"], "contract_schema_post_mvp_only_not_mvp_payment")
        b = dtc["valid_binding"]
        self.assertTrue(set(self.defs["DomainTrustBinding"]["required"]).issubset(b.keys()))
        self.assertRegex(b["policy_sha256"], LOWER_SHA256_RE)
        self.assertTrue(all(UPPER_METHOD_RE.match(m) for m in b["allowed_methods"]))
        self.assertIn(b["peer_scope"], self.defs["PeerTrustScope"]["enum"])

        self.assertTrue(_preliminary_matches(b, dtc["valid_request"]))
        self.assertEqual(
            _authorize_destination(b, dtc["valid_request"], pinned_policy_sha256=b["policy_sha256"]),
            (True, "ALLOW"),
        )
        self.assertEqual(
            _authorize_destination(b, dtc["valid_request"], pinned_policy_sha256=None),
            (False, "POLICY_DIGEST_MISMATCH"),
        )
        self.assertEqual(
            _authorize_destination(
                b,
                {**dtc["valid_request"], "web_tainted": False, "taint_level": "future_taint_v9"},
                pinned_policy_sha256=b["policy_sha256"],
            ),
            (False, "TAINT_DENIED"),
        )
        for enc in ("%00", "%20", "%23", "%3f", "%3F"):
            with self.subTest(encoded_path=enc):
                self.assertEqual(
                    _authorize_destination(
                        b,
                        {**dtc["valid_request"], "path": f"/checkout/pay{enc}x"},
                        pinned_policy_sha256=b["policy_sha256"],
                    ),
                    (False, "PATH_PREFIX_DENIED"),
                )

        # Canonical origin mirror edge cases matching vault_ipc/origin.rs.
        host_253 = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 57}.com"
        host_254 = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 58}.com"
        self.assertEqual(len(host_253), 253)
        self.assertEqual(len(host_254), 254)
        for origin, expected in [
            (f"https://{host_253}", True),
            (f"https://{host_254}", False),
            (f"https://{'a' * 63}.example.com", True),
            (f"https://{'a' * 64}.example.com", False),
            ("https://example.com:\u0668\u0664\u0664\u0663", False),
            ("https://example.com\x01", False),
            ("https://xn--80aswg.xn--p1ai", True),
            ("https://xn--a1.com", False),
            ("https://xn---tda.com", False),
            ("https://xn--e-xbb.example", False),
        ]:
            with self.subTest(origin=origin):
                self.assertEqual(_is_canonical_https_origin(origin), expected)

        for neg in dtc["negative_requests"]:
            with self.subTest(negative=neg["name"]):
                tb = copy.deepcopy(b)
                tb.update(neg.get("binding_override", {}))
                tr = copy.deepcopy(dtc["valid_request"])
                tr.update(neg["override"])
                self.assertEqual(_preliminary_matches(tb, tr), neg["preliminary_expected"])
                ok, reason = _authorize_destination(
                    tb,
                    tr,
                    pinned_policy_sha256=b["policy_sha256"],
                    spent_usd_micros=neg.get("spent_usd_micros", 0),
                    spent_tokens=neg.get("spent_tokens", 0),
                    spent_wall_time_ms=neg.get("spent_wall_time_ms", 0),
                    spent_steps=neg.get("spent_steps", 0),
                )
                self.assertFalse(ok)
                self.assertEqual(reason, neg["final_reason"])

    def test_otp_concurrent_race_and_lost_ack(self) -> None:
        cfg = self.data["otp_race_case"]
        for revoke_before_late_ack in (False, True):
            with self.subTest(revoke_before_late_ack=revoke_before_late_ack):
                slot = _OtpSlot()
                ok1, r1 = slot.use(cfg["first_caller"]["operation_key"], ack_lost=cfg["first_caller"]["ack_lost"])
                ok2, r2 = slot.use(cfg["second_caller"]["operation_key"], ack_lost=cfg["second_caller"]["ack_lost"])
                ok1_retry, r1_retry = slot.use(cfg["first_caller"]["operation_key"], ack_lost=False)

                self.assertEqual((ok1, r1), (False, "UNKNOWN_HOLD_RESERVE"))
                self.assertEqual((ok2, r2), (False, cfg["expected_second_reason"]))
                self.assertEqual((ok1_retry, r1_retry), (False, "UNKNOWN_HOLD_RESERVE"))
                self.assertEqual(slot.consume_count, cfg["expected_consume_count"])
                self.assertEqual(slot.state, cfg["expected_first_state_after_loss"])
                self.assertEqual(slot.reserve_held, cfg["expected_reserve_held_after_loss"])
                self.assertEqual(slot.settle_count, 0)

                if revoke_before_late_ack:
                    slot.revoke()
                state_after, released = slot.apply_late_ack(cfg["first_caller"]["operation_key"])
                dup_state, dup_released = slot.apply_late_ack(cfg["first_caller"]["operation_key"])
                self.assertEqual((state_after, dup_state), ("consumed", "consumed"))
                self.assertEqual((slot.settle_count, slot.reserve_held), (1, False))
                self.assertEqual(released, not revoke_before_late_ack)
                self.assertEqual(dup_released, not revoke_before_late_ack)
                if revoke_before_late_ack:
                    self.assertTrue(slot.revoked)
                    self.assertEqual(slot.use("op-after-revoke", ack_lost=False), (False, "OTP_REVOKED"))

    def test_dlp_verdict_projection_all_classes(self) -> None:
        cases = self.data["dlp_projection_cases"]
        req_keys = set(self.defs["DlpVerdict"]["required"])
        valid_actions = set(self.defs["DlpAction"]["enum"])
        valid_classes = set(self.defs["DataSensitivityClass"]["enum"])
        self.assertEqual(set(_NEUTRAL_DLP_CODE_BY_ACTION), valid_actions)
        self.assertEqual(_KNOWN_DLP_CLASSES, valid_classes)
        covered_classes: set[str] = set()
        covered_actions: set[str] = set()
        for c in cases:
            with self.subTest(projection=c["id"]):
                verdict = c["verdict"]
                self.assertTrue(req_keys.issubset(verdict.keys()))
                self.assertIn(verdict["action"], valid_actions)
                self.assertTrue(set(verdict["matched_classes"]).issubset(valid_classes))
                self.assertTrue(bool(verdict["redacted_evidence_hash"]))
                covered_classes.update(verdict["matched_classes"])
                covered_actions.add(verdict["action"])
                projected = _project_dlp_verdict_for_agent(
                    verdict,
                    has_vault_ref=c["has_vault_ref"],
                    is_clipboard_import=False,
                )
                self.assertEqual(projected, c["expected_agent_projection"])
                self.assertEqual(projected["matched_classes"], [])
                self.assertNotIn("redacted_evidence_hash", projected)
        self.assertEqual(covered_classes, valid_classes)
        self.assertEqual(covered_actions, valid_actions)
        # All 8 classes x all 5 DlpAction values x vault_ref presence never disclose class or reason.
        for cls_name in sorted(valid_classes):
            for action in sorted(valid_actions):
                neutral = _NEUTRAL_DLP_CODE_BY_ACTION[action]
                secret_rule = f"RULE_{cls_name.upper()}"
                secret_reason = f"REASON_{cls_name.upper()}"
                verdict = {
                    "action": action,
                    "matched_classes": [cls_name],
                    "rule_id": secret_rule,
                    "reason_code": secret_reason,
                    "redacted_evidence_hash": "0" * 64,
                }
                for has_ref in (False, True):
                    with self.subTest(matrix_class=cls_name, action=action, has_vault_ref=has_ref):
                        projected = _project_dlp_verdict_for_agent(
                            verdict,
                            has_vault_ref=has_ref,
                            is_clipboard_import=False,
                        )
                        self.assertEqual(
                            projected,
                            {
                                "action": action,
                                "matched_classes": [],
                                "rule_id": neutral,
                                "reason_code": neutral,
                            },
                        )
                        blob = json.dumps(projected)
                        self.assertNotIn(cls_name, blob)
                        self.assertNotIn(secret_rule, blob)
                        self.assertNotIn(secret_reason, blob)
                        self.assertNotIn("redacted_evidence_hash", projected)
        # Unknown fields, unknown actions/classes, and malformed verdicts fail closed without leaking.
        fail_closed = {"action": "deny", "matched_classes": [], "rule_id": "DLP_DENY", "reason_code": "DLP_DENY"}
        for label, bad_verdict in [
            ("unknown_field_allow", {"action": "allow", "matched_classes": ["personal_pii"], "rule_id": "R_PII", "reason_code": "C_PII", "future_field": "LEAK_CANARY"}),
            ("unknown_field_deny", {"action": "deny", "matched_classes": ["bank_card"], "rule_id": "R_CARD", "reason_code": "C_CARD", "extra_reason": "LEAK_CANARY"}),
            ("unknown_action", {"action": "future_action", "matched_classes": ["tax_id"], "rule_id": "R_TAX", "reason_code": "C_TAX"}),
            ("unknown_class", {"action": "allow", "matched_classes": ["future_class"], "rule_id": "R_FUT", "reason_code": "C_FUT"}),
            ("classes_none", {"action": "allow", "matched_classes": None, "rule_id": "R", "reason_code": "C"}),
            ("classes_str", {"action": "redact", "matched_classes": "bank_card", "rule_id": "R", "reason_code": "C"}),
            ("classes_int_item", {"action": "require_approval", "matched_classes": [123], "rule_id": "R", "reason_code": "C"}),
            ("missing_rule_id", {"action": "allow", "matched_classes": [], "reason_code": "C"}),
            ("blank_reason_code", {"action": "allow", "matched_classes": [], "rule_id": "R", "reason_code": "   "}),
            ("bad_evidence_hash_type", {"action": "allow", "matched_classes": [], "rule_id": "R", "reason_code": "C", "redacted_evidence_hash": 42}),
            ("non_dict", None),
        ]:
            for has_ref in (False, True):
                with self.subTest(bad_verdict=label, has_vault_ref=has_ref):
                    projected = _project_dlp_verdict_for_agent(
                        bad_verdict,
                        has_vault_ref=has_ref,
                        is_clipboard_import=False,
                    )
                    self.assertEqual(projected, fail_closed)
                    self.assertNotIn("LEAK_CANARY", json.dumps(projected))
        # Clipboard import NEVER returns DlpVerdict or matched_classes even for valid or unknown-field verdicts.
        for clip_input in (cases[0]["verdict"], {"action": "allow", "future_field": "LEAK_CANARY"}):
            clip_proj = _project_dlp_verdict_for_agent(
                clip_input,
                has_vault_ref=True,
                is_clipboard_import=True,
            )
            self.assertEqual(
                clip_proj,
                {"status": "rejected_or_opaque", "code": "IMPORT_UNAVAILABLE", "hint": "vault:***"},
            )
            self.assertNotIn("matched_classes", clip_proj)
            self.assertNotIn("redacted_evidence_hash", clip_proj)
            self.assertNotIn("LEAK_CANARY", json.dumps(clip_proj))

    def test_mode_c_admission_fails_closed(self) -> None:
        mc = self.data["mode_c_case"]
        self.assertEqual(mc["verification_issue"], "#33")
        self.assertFalse(mc["current_os_verified"])
        required = set(mc["required_os_controls"])
        self.assertEqual(
            _evaluate_mode_c_admission(
                required,
                required,
                env_wrapper_mode="none",
                os_profile_verified=True,
            ),
            (True, "ADMITTED", True),
        )
        for neg in mc["negative_cases"]:
            with self.subTest(mode_c_negative=neg["name"]):
                ok, reason, handed_off = _evaluate_mode_c_admission(
                    required,
                    set(neg["os_controls"]),
                    env_wrapper_mode=neg["env_wrapper_mode"],
                    os_profile_verified=neg["os_profile_verified"],
                )
                self.assertFalse(ok)
                self.assertFalse(handed_off)
                self.assertEqual(reason, neg["expected_reason"])

    def test_docs_cover_all_matrices_without_file_urls(self) -> None:
        res_txt = DOC_RESOURCES.read_text(encoding="utf-8")
        sec_txt = DOC_SECRETS.read_text(encoding="utf-8")
        readme_txt = DOC_README.read_text(encoding="utf-8")

        for doc_txt in (res_txt, sec_txt):
            self.assertNotIn("file:///", doc_txt)
        for r in self.data["resources"]:
            self.assertIn(f"`{r['id']}`", res_txt)
        for b in self.data["n_minus_1_and_channels"]["os_bypasses"]:
            self.assertIn(b, res_txt)
        for iss in self.data["n_minus_1_and_channels"]["os_verification_issues"]:
            self.assertIn(iss, res_txt)
        for cls_name in self.data["sensitivity_classes"]:
            self.assertIn(f"`{cls_name}`", sec_txt)
        for st in self.data["secret_subtypes"]:
            self.assertIn(f"`{st['id']}`", sec_txt)
        for ch in self.data["leakage_channels"]:
            self.assertIn(f"`{ch}`", sec_txt)
        for canary in (self.data["mode_c_case"]["synthetic_canary"],):
            self.assertNotIn(canary, res_txt)
            self.assertNotIn(canary, sec_txt)
        fixture_ref_re = re.compile(
            r"fixtures/epic32/resources\.json(?:\]\([^)]*\))?[`)]?\s*(?:\(([^)]+)\)|,\s*раздел\s+`([a-z0-9_]+)`)"
        )
        referenced_keys: list[str] = []
        for doc_txt in (res_txt, sec_txt):
            for grp_parens, grp_section in fixture_ref_re.findall(doc_txt):
                if grp_parens:
                    referenced_keys.extend(re.findall(r"`([a-z][a-z0-9_]*)`", grp_parens))
                if grp_section:
                    referenced_keys.append(grp_section)
        self.assertGreaterEqual(len(referenced_keys), 4)
        for key in referenced_keys:
            self.assertIn(key, self.data)
        self.assertIn("architecture/resource-access.md", readme_txt)
        self.assertIn("architecture/secret-handling.md", readme_txt)
        self.assertIn("changed_delegation", res_txt)
        self.assertIn("manifest_schema_min", res_txt)
        self.assertIn("mode_c_case.synthetic_canary", sec_txt)


if __name__ == "__main__":
    unittest.main()
