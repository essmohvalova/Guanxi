#!/usr/bin/env python3
"""Offline stdlib-only audit utility comparing fixtures/epic32/origin_compat_corpus.json
against a policy wrapper over Python's urlsplit, a custom pure RFC 3492 Punycode decoder,
unicodedata NFC/categories, and legacy encodings.idna (IDNA2003 / RFC 3490).

Note: `stdlib_discrepancy_count` reflects this wrapper (including SPECIAL_TLDS, scalar/category,
NFC, and CheckHyphens checks) rather than raw Python stdlib alone; `idna2003_divergence_ids`
is evaluated only on `expected_accept` cases (`expected_verdict != "reject"`).

Zero network access; zero external dependencies.

Usage:
    python3 bench/origin_parity_audit.py
    python3 bench/origin_parity_audit.py --json
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import unicodedata
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_CORPUS = ROOT / "fixtures" / "epic32" / "origin_compat_corpus.json"
SPECIAL_TLDS = frozenset(
    {"localhost", "local", "internal", "localdomain", "onion", "arpa", "test", "invalid"}
)
DISALLOWED_CATEGORIES = frozenset({"Cc", "Cf", "Cn", "Co", "So", "Zs", "Zl", "Zp"})
DISALLOWED_LABEL_CHARS = frozenset(
    {
        ".",
        "\u034f",
        "\u115f",
        "\u1160",
        "\u17b4",
        "\u17b5",
        "\u2065",
        "\u2800",
        "\u3002",
        "\u3164",
        "\uff0e",
        "\uff61",
        "\uffa0",
        "\ufffc",
        "\ufffd",
        "\U0001d159",
    }
)


def _is_disallowed_scalar(ch: str) -> bool:
    cp = ord(ch)
    return (
        ch in DISALLOWED_LABEL_CHARS
        or unicodedata.category(ch) in DISALLOWED_CATEGORIES
        or 0xFE00 <= cp <= 0xFE0F
        or 0xE0100 <= cp <= 0xE01EF
        or 0xFDD0 <= cp <= 0xFDEF
        or (cp & 0xFFFE) == 0xFFFE
    )


def _punycode_decode_label(puny_body: str) -> str:
    """Minimal RFC 3492 decoder for auditing A-labels without IDNA2003 side effects."""
    if not puny_body or len(puny_body) > 59:
        raise ValueError("punycode body length must be in 1..=59")
    base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
    bias, n, i = 72, 128, 0
    if "-" in puny_body:
        basic, encoded = puny_body.rsplit("-", 1)
        if not basic:
            raise ValueError("empty basic prefix before '-'")
        output = list(basic)
    else:
        basic = ""
        encoded = puny_body
        output = []
    if not encoded:
        raise ValueError("empty non-ASCII encoded section")

    pos = 0
    while pos < len(encoded):
        oldi, w, k = i, 1, base
        while True:
            if pos >= len(encoded):
                raise ValueError("truncated punycode stream")
            ch = encoded[pos]
            pos += 1
            if "a" <= ch <= "z":
                digit = ord(ch) - ord("a")
            elif "0" <= ch <= "9":
                digit = 26 + ord(ch) - ord("0")
            else:
                raise ValueError(f"invalid punycode digit {ch!r}")
            i += digit * w
            t = tmin if k <= bias else (tmax if k >= bias + tmax else k - bias)
            if digit < t:
                break
            w *= base - t
            k += base

        if len(output) >= 63:
            raise ValueError("decoded label exceeds 63 scalars")
        out_len_plus_1 = len(output) + 1
        delta = i - oldi
        delta = delta // damp if len(output) == len(basic) else delta // 2
        delta += delta // out_len_plus_1
        ak = 0
        while delta > ((base - tmin) * tmax) // 2:
            delta //= base - tmin
            ak += base
        bias = ak + ((base - tmin + 1) * delta) // (delta + skew)
        n += i // out_len_plus_1
        i %= out_len_plus_1
        if n < 128 or 0xD800 <= n <= 0xDFFF or n > 0x10FFFF:
            raise ValueError(f"invalid decoded code point U+{n:04X}")
        output.insert(i, chr(n))
        i += 1
    return "".join(output)


def punycode_decode_domain(host: str) -> str:
    """Decode every `xn--` label in an ASCII hostname using RFC 3492."""
    out_labels: list[str] = []
    for label in host.split("."):
        if label.startswith("xn--"):
            out_labels.append(_punycode_decode_label(label[4:]))
        else:
            out_labels.append(label)
    return ".".join(out_labels)


def _is_ip_like(host: str) -> bool:
    if host.startswith("[") or host.endswith("]"):
        return True
    labels = host.split(".")
    return all(
        lbl.isdigit() or (lbl.lower().startswith("0x") and all(c in "0123456789abcdefABCDEF" for c in lbl[2:]) and len(lbl) > 2)
        for lbl in labels
    )


def _evaluate_python_stdlib(raw_input: str) -> dict[str, object]:
    if not raw_input.startswith("https://"):
        return {"stdlib_accept": False, "reason": "non_canonical_scheme", "idna2003_roundtrip": None}
    authority = raw_input[len("https://") :]
    if not authority or any(c in authority for c in "/?#@\\[] \t\r\n"):
        return {"stdlib_accept": False, "reason": "non_canonical_authority", "idna2003_roundtrip": None}

    try:
        parsed = urlsplit(raw_input)
        port = parsed.port
    except ValueError:
        return {"stdlib_accept": False, "reason": "invalid_port", "idna2003_roundtrip": None}

    if ":" in authority:
        host, port_str = authority.split(":", 1)
        if not port_str or ":" in port_str or not port_str.isascii() or not port_str.isdigit() or port_str.startswith("0"):
            return {"stdlib_accept": False, "reason": "non_canonical_port_syntax", "idna2003_roundtrip": None}
        if port is None or port == 0 or port == 443 or port > 65535:
            return {"stdlib_accept": False, "reason": "forbidden_port", "idna2003_roundtrip": None}
    else:
        host = authority

    if (
        not host
        or len(host) > 253
        or host.startswith(".")
        or host.endswith(".")
        or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-." for c in host)
    ):
        return {"stdlib_accept": False, "reason": "non_canonical_host", "idna2003_roundtrip": None}

    if _is_ip_like(host):
        return {"stdlib_accept": False, "reason": "ip_literal", "idna2003_roundtrip": None}
    labels = host.split(".")
    if len(labels) < 2:
        return {"stdlib_accept": False, "reason": "special_tld", "idna2003_roundtrip": None}
    for label in labels:
        if not label or len(label) > 63:
            return {"stdlib_accept": False, "reason": "invalid_label_length", "idna2003_roundtrip": None}
        if label.startswith("-") or label.endswith("-"):
            return {"stdlib_accept": False, "reason": "invalid_raw_hyphen", "idna2003_roundtrip": None}
        if len(label) >= 4 and label[2:4] == "--" and not label.startswith("xn--"):
            return {"stdlib_accept": False, "reason": "invalid_raw_rldh", "idna2003_roundtrip": None}
        if label.startswith("xn--") and (len(label) < 6 or len(label) - 4 > 59):
            return {"stdlib_accept": False, "reason": "invalid_punycode_length", "idna2003_roundtrip": None}

    tld = labels[-1]
    if tld in SPECIAL_TLDS or host.endswith((".home.arpa", ".in-addr.arpa", ".ip6.arpa")):
        return {"stdlib_accept": False, "reason": "special_tld", "idna2003_roundtrip": None}
    is_alpha_tld = len(tld) >= 2 and all("a" <= ch <= "z" for ch in tld)
    is_punycode_tld = tld.startswith("xn--") and len(tld) >= 6
    if not (is_alpha_tld or is_punycode_tld):
        return {"stdlib_accept": False, "reason": "invalid_tld", "idna2003_roundtrip": None}

    decoded_labels: list[str] = []
    try:
        for label in labels:
            decoded_labels.append(
                _punycode_decode_label(label[4:]) if label.startswith("xn--") else label
            )
    except ValueError as exc:
        return {"stdlib_accept": False, "reason": f"punycode_error:{exc}", "idna2003_roundtrip": None}
    decoded = ".".join(decoded_labels)

    idna2003_rt: str | None
    try:
        idna2003_rt = decoded.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        idna2003_rt = None

    has_leading_m = any(
        lbl and unicodedata.category(lbl[0]) in {"Mn", "Mc", "Me"} for lbl in decoded_labels
    )
    has_bad_hyphen = any(
        not lbl or lbl.startswith("-") or lbl.endswith("-") or (len(lbl) >= 4 and lbl[2:4] == "--")
        for lbl in decoded_labels
    )
    has_disallowed_scalar = any(
        _is_disallowed_scalar(ch) for lbl in decoded_labels for ch in lbl
    )
    has_non_nfc = any(lbl != unicodedata.normalize("NFC", lbl) for lbl in decoded_labels)
    has_upper = any(
        unicodedata.category(ch) in {"Lu", "Lt"} for lbl in decoded_labels for ch in lbl
    )
    accepted = not (
        has_leading_m or has_bad_hyphen or has_disallowed_scalar or has_non_nfc or has_upper
    )

    return {
        "stdlib_accept": accepted,
        "reason": "accepted" if accepted else "unicode_policy_rejected",
        "decoded_host": decoded,
        "idna2003_roundtrip": idna2003_rt,
        "idna2003_differs": idna2003_rt != host,
    }


def run_audit(corpus_path: pathlib.Path = DEFAULT_CORPUS) -> dict[str, object]:
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    rows: list[dict[str, object]] = []
    discrepancies: list[str] = []
    idna2003_divergences: list[str] = []

    for case in corpus["cases"]:
        expected_accept = case["expected_verdict"] != "reject"
        res = _evaluate_python_stdlib(case["input"])
        if res["stdlib_accept"] != expected_accept:
            discrepancies.append(case["id"])
        if expected_accept and res.get("idna2003_differs"):
            idna2003_divergences.append(case["id"])
        rows.append(
            {
                "id": case["id"],
                "category": case["category"],
                "input": case["input"],
                "expected_verdict": case["expected_verdict"],
                **res,
            }
        )

    return {
        "suite": "origin_parity_audit_python",
        "python_version": sys.version.split()[0],
        "unicode_version": unicodedata.unidata_version,
        "total_cases": len(rows),
        "known_rust_gaps_declared": len(corpus.get("known_rust_gaps", {})),
        "stdlib_discrepancy_count": len(discrepancies),
        "stdlib_discrepancy_ids": discrepancies,
        "idna2003_divergence_ids": idna2003_divergences,
        "rows": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit origin compatibility corpus with Python stdlib")
    parser.add_argument("--corpus", type=pathlib.Path, default=DEFAULT_CORPUS)
    parser.add_argument("--json", action="store_true", help="Emit full JSON report")
    args = parser.parse_args(argv)

    report = run_audit(args.corpus)
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print(
            f"origin_parity_audit python={report['python_version']} "
            f"unicode={report['unicode_version']} total={report['total_cases']} "
            f"known_rust_gaps={report['known_rust_gaps_declared']} "
            f"stdlib_discrepancies={report['stdlib_discrepancy_count']} "
            f"ids={report['stdlib_discrepancy_ids']} "
            f"idna2003_divergences={report['idna2003_divergence_ids']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
