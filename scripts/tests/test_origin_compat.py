"""Validation and stdlib reference audit tests for fixtures/epic32/origin_compat_corpus.json."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import re
import unicodedata
import unittest
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS_PATH = ROOT / "fixtures" / "epic32" / "origin_compat_corpus.json"
LEGACY_PARITY_PATH = ROOT / "fixtures" / "idna_origin_parity.json"
ADR_0011_PATH = ROOT / "docs" / "adrs" / "ADR-0011-idna-psl-and-canonical-https-origin.md"
MATRIX_PATH = ROOT / "docs" / "research" / "origin-idna-psl-matrix.md"
BENCH_AUDIT_PATH = ROOT / "bench" / "origin_parity_audit.py"

REQUIRED_KEYS = {
    "id",
    "category",
    "standard_ref",
    "input",
    "expected_verdict",
    "expected_origin",
    "reason",
    "psl_note",
}
VALID_VERDICTS = {"accept", "accept_with_risk_warning", "reject"}
REQUIRED_CATEGORIES = {
    "canonical_port",
    "scheme_authority",
    "special_tld_local",
    "unicode_vs_punycode",
    "rfc5891_structural",
    "rfc5892_contextj",
    "rfc5892_contexto",
    "rfc5892_disallowed_casefold",
    "rfc5893_bidi",
    "uts46_non_transitional",
    "uts39_confusable",
    "psl_and_subdomain_isolation",
}

SPEC = importlib.util.spec_from_file_location("origin_parity_audit", BENCH_AUDIT_PATH)
assert SPEC is not None and SPEC.loader is not None
audit_mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit_mod)


class TestOriginCompatCorpus(unittest.TestCase):
    def test_corpus_encoding_schema_hygiene_and_cross_doc_gap_sync(self) -> None:
        raw_bytes = CORPUS_PATH.read_bytes()
        self.assertNotIn(b"\r\n", raw_bytes, "corpus must use LF endings")
        self.assertTrue(raw_bytes.endswith(b"\n"), "corpus must end with LF")
        corpus = json.loads(raw_bytes.decode("utf-8", errors="strict"))

        self.assertEqual(corpus["schema_version"], "1.0")
        self.assertIsInstance(corpus["known_rust_gaps"], dict)
        cases = corpus["cases"]
        self.assertGreaterEqual(len(cases), 60)

        seen_ids: set[str] = set()
        seen_inputs: set[str] = set()
        seen_categories: set[str] = set()

        for case in cases:
            self.assertEqual(set(case.keys()), REQUIRED_KEYS, f"bad keys in {case.get('id')}")
            cid = case["id"]
            self.assertRegex(cid, r"^ORG-\d{3}$")
            self.assertNotIn(cid, seen_ids, f"duplicate id {cid}")
            seen_ids.add(cid)

            inp = case["input"]
            self.assertIsInstance(inp, str)
            self.assertNotIn(inp, seen_inputs, f"duplicate input {inp}")
            seen_inputs.add(inp)

            # Synthetic hygiene: ensure no contiguous 13-19 digit PAN-like token slipped in.
            self.assertIsNone(re.search(r"\d{13,19}", inp), f"unexpected long digit run in {cid}")

            verdict = case["expected_verdict"]
            self.assertIn(verdict, VALID_VERDICTS, f"invalid verdict in {cid}")
            if verdict == "reject":
                self.assertIsNone(case["expected_origin"], f"{cid} reject must have null origin")
            else:
                self.assertEqual(case["expected_origin"], inp, f"{cid} accepted origin mismatch")

            self.assertTrue(case["standard_ref"].strip())
            self.assertTrue(case["reason"].strip())
            self.assertTrue(case["psl_note"].strip())
            seen_categories.add(case["category"])

        self.assertTrue(REQUIRED_CATEGORIES.issubset(seen_categories))

        # Every declared known_rust_gap ID must exist in cases as "reject" and appear in ADR-0011 + matrix.
        adr_text = ADR_0011_PATH.read_text(encoding="utf-8")
        matrix_text = MATRIX_PATH.read_text(encoding="utf-8")
        by_id = {c["id"]: c for c in cases}
        for gap_id in corpus["known_rust_gaps"]:
            self.assertIn(gap_id, by_id)
            self.assertEqual(by_id[gap_id]["expected_verdict"], "reject")
            self.assertIn(gap_id, adr_text, f"{gap_id} missing from ADR-0011")
            self.assertIn(gap_id, matrix_text, f"{gap_id} missing from origin-idna-psl-matrix.md")

    def test_stdlib_reference_audit_and_key_standard_invariants(self) -> None:
        report = audit_mod.run_audit(CORPUS_PATH)
        self.assertEqual(report["total_cases"], 80)
        self.assertEqual(len(report["rows"]), 80)
        self.assertIn("unicode_version", report)
        self.assertIn("python_version", report)

        # Port invariants via stdlib urlsplit.
        self.assertEqual(urlsplit("https://api.example.com").port, None)
        self.assertEqual(urlsplit("https://api.example.com:8443").port, 8443)
        self.assertEqual(urlsplit("https://api.example.com:443").port, 443)
        with self.assertRaises(ValueError):
            _ = urlsplit("https://api.example.com:65536").port

        # Verify critical Punycode decoding matches documented code points in stdlib Python.
        expected_decodes = {
            "xn--ll-0ea.example": "l\u00b7l.example",
            "xn--aa-0ea.example": "a\u00b7a.example",
            "xn--wva.example": "\u0375.example",
            "xn--vek.example": "\u30fb.example",
            "xn--8hb20a.example": "\u0660\u06f0.example",
            "xn--kha.example": "\u017f.example",
            "xn--sba.example": "\u00b5.example",
            "xn--oce.example": "\u13f8.example",
            "xn--qei.example": "\u2764.example",
            "xn--zva.example": "\u0378.example",
            "xn--4db.example": "\u05d0.example",
            "xn--a-0hc.example": "a\u05d0.example",
            "xn--pple-43d.example": "\u0430pple.example",
            "xn--80a.example": "\u0430.example",
            "xn--0ug.example": "\u200c.example",
            "xn--1ug.example": "\u200d.example",
            "xn--strae-oqa.example": "stra\u00dfe.example",
        }
        for a_label, expected_u_label in expected_decodes.items():
            decoded = audit_mod.punycode_decode_domain(a_label)
            self.assertEqual(
                decoded,
                expected_u_label,
                f"Punycode mismatch for {a_label}: got {decoded!r}, expected {expected_u_label!r}",
            )

        # Verify Unicode categories behind RFC 5892 / 5891 vectors.
        self.assertEqual(unicodedata.category("\u0378"), "Cn")
        self.assertEqual(unicodedata.category("\u2764"), "So")
        self.assertEqual(unicodedata.category("\u017f"), "Ll")
        self.assertEqual(unicodedata.category("\u13f8"), "Ll")
        self.assertEqual(unicodedata.category("\u200c"), "Cf")
        self.assertEqual(unicodedata.category("\u200d"), "Cf")
        self.assertEqual(unicodedata.category("\ue000"), "Co")

        # Verify exact discrepancies of the wrapped stdlib audit (not raw stdlib alone)
        # and IDNA2003 divergence evaluated only over expected_accept vectors.
        self.assertEqual(
            report["stdlib_discrepancy_ids"],
            [
                "ORG-054",
                "ORG-055",
                "ORG-056",
                "ORG-057",
                "ORG-059",
                "ORG-060",
                "ORG-061",
                "ORG-065",
            ],
        )
        self.assertEqual(report["stdlib_discrepancy_count"], 8)
        self.assertEqual(report["idna2003_divergence_ids"], ["ORG-066"])

        rows_by_id = {row["id"]: row for row in report["rows"]}
        self.assertFalse(rows_by_id["ORG-079"]["stdlib_accept"])
        self.assertEqual(rows_by_id["ORG-079"]["decoded_host"], "a\u3002b.example")
        self.assertFalse(rows_by_id["ORG-080"]["stdlib_accept"])

        # Boundary checks for Punycode body length, label length, TLD rule, Cc and Zs rejection.
        with self.assertRaises(ValueError):
            _ = audit_mod._punycode_decode_label("z" * 60)
        self.assertFalse(audit_mod._evaluate_python_stdlib("https://" + "a" * 64 + ".example")["stdlib_accept"])
        self.assertFalse(audit_mod._evaluate_python_stdlib("https://a.123")["stdlib_accept"])
        self.assertFalse(audit_mod._evaluate_python_stdlib("https://xn--a.com")["stdlib_accept"])
        self.assertFalse(audit_mod._evaluate_python_stdlib("https://xn--a-4ba.com")["stdlib_accept"])

        # Contrast legacy Python encodings.idna (IDNA2003): collapses sharp-s to "ss".
        self.assertEqual("straße.example".encode("idna").decode("ascii"), "strasse.example")

        # --json output must stay pure ASCII so non-UTF-8 consoles (e.g. Windows cp1251) never fail.
        json_buf = io.StringIO()
        with contextlib.redirect_stdout(json_buf):
            self.assertEqual(audit_mod.main(["--json"]), 0)
        json_out = json_buf.getvalue()
        self.assertTrue(json_out.isascii(), "--json output must be ASCII-escaped")
        self.assertEqual(json.loads(json_out)["total_cases"], 80)

    def test_legacy_parity_fixture_polarity_matches_unified_corpus(self) -> None:
        legacy = json.loads(LEGACY_PARITY_PATH.read_text(encoding="utf-8"))
        corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
        by_input = {c["input"]: c for c in corpus["cases"]}
        overlap = 0
        for item in legacy["cases"]:
            if item["origin"] in by_input:
                overlap += 1
                unified = by_input[item["origin"]]
                self.assertEqual(
                    unified["expected_verdict"] != "reject",
                    item["expected_valid"],
                    f"polarity mismatch for {item['origin']} ({unified['id']})",
                )
        self.assertGreaterEqual(overlap, 15)

    def test_cherokee_and_input_lu_singleton_regressions(self) -> None:
        # Kept separate from the 80-vector corpus so corpus size and baseline counts stay unchanged.
        # Verified 2026-12-23 against IANA idna-tables-12.0.0 (13A0-13F5 PVALID, 13F8-13FD DISALLOWED)
        # and Unicode 16.0.0 IdnaMappingTable.txt (13A0..13F4 valid, 13F8 mapped -> 13F0).
        self.assertEqual(audit_mod.punycode_decode_domain("xn--gce.example"), "\u13f0.example")
        self.assertEqual(audit_mod.punycode_decode_domain("xn--oce.example"), "\u13f8.example")
        self.assertEqual(unicodedata.category("\u13f0"), "Lu")
        self.assertEqual(unicodedata.category("\u13f8"), "Ll")
        self.assertEqual("\u13f8".lower(), "\u13f8")

        # U+13F0 (xn--gce.example) is PVALID in RFC 5892; the wrapper rejects it solely via Lu policy.
        # U+13F8 (xn--oce.example) is a known wrapper/origin.rs gap (ORG-061).
        self.assertFalse(audit_mod._evaluate_python_stdlib("https://xn--gce.example")["stdlib_accept"])
        self.assertTrue(audit_mod._evaluate_python_stdlib("https://xn--oce.example")["stdlib_accept"])
        self.assertFalse(audit_mod._evaluate_python_stdlib("https://\u13f0.example")["stdlib_accept"])
        self.assertFalse(audit_mod._evaluate_python_stdlib("https://\u13f8.example")["stdlib_accept"])

        # Input-boundary Lu checks: U+212A/U+212B/U+2126 fail NFC stability; U+0130 is NFC-stable
        # yet expands on lowercasing and is DISALLOWED in RFC 5892.
        for a_label, ch, expected_nfc in [
            ("xn--62g.example", "\u212a", "K"),
            ("xn--72g.example", "\u212b", "\u00c5"),
            ("xn--22g.example", "\u2126", "\u03a9"),
            ("xn--bfa.example", "\u0130", "\u0130"),
        ]:
            self.assertEqual(audit_mod.punycode_decode_domain(a_label), f"{ch}.example")
            self.assertEqual(unicodedata.category(ch), "Lu")
            self.assertEqual(unicodedata.normalize("NFC", ch), expected_nfc)
            self.assertFalse(audit_mod._evaluate_python_stdlib(f"https://{ch}.example")["stdlib_accept"])
            self.assertFalse(audit_mod._evaluate_python_stdlib(f"https://{a_label}")["stdlib_accept"])
        self.assertEqual("\u0130".lower(), "i\u0307")

    def test_existing_binding_rules_snapshot_fail_closed_model(self) -> None:
        # Reference risk model for #81 (NOT product code in guanxid): verifies fail-closed
        # handling of unavailable, corrupted, or ambiguous Unicode/IDNA/PSL rule snapshots
        # for an ALREADY EXISTING DomainTrustBinding.
        def snapshot_sha256(snapshot: dict) -> str:
            payload = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return hashlib.sha256(payload).hexdigest()

        def evaluate_existing_binding(
            binding: dict,
            *,
            request_origin: str,
            active_snapshot: dict | None,
            pinned_active_sha256: str | None,
            last_verified_snapshot: dict | None,
            pinned_fallback_sha256: str | None,
            update_unavailable: bool = False,
            contract_accepts_origin: bool = True,
        ) -> tuple[bool, str, dict]:
            if binding.get("revoked"):
                return False, "binding_revoked", {"dispatch_allowed": False, "effects": 0}
            if not contract_accepts_origin or request_origin != binding.get("origin"):
                return (
                    False,
                    "parser_divergence_or_origin_mismatch",
                    {"dispatch_allowed": False, "effects": 0},
                )

            def check_snapshot(snap: dict | None, pinned_sha: str | None) -> tuple[str | None, str]:
                if snap is None:
                    return None, "rules_snapshot_unavailable"
                if not isinstance(pinned_sha, str) or len(pinned_sha) != 64:
                    return None, "rules_snapshot_corrupted"
                if snapshot_sha256(snap) != pinned_sha:
                    return None, "rules_snapshot_corrupted"
                entries = snap.get("origins")
                if not isinstance(entries, dict):
                    return None, "rules_snapshot_corrupted"
                verdict = entries.get(request_origin)
                if verdict == "ambiguous":
                    return None, "rules_snapshot_ambiguous"
                if verdict not in {"accept", "reject"}:
                    return None, "rules_snapshot_unclassified"
                return verdict, "ok"

            active_verdict, active_err = check_snapshot(active_snapshot, pinned_active_sha256)
            if active_verdict is not None:
                if active_verdict == "reject":
                    return (
                        False,
                        "origin_rejected_by_rules",
                        {"dispatch_allowed": False, "effects": 0},
                    )
                return (
                    True,
                    "allow_with_staleness_warning" if update_unavailable else "allow",
                    {
                        "dispatch_allowed": True,
                        "staleness_warning": update_unavailable,
                        "effects": 1,
                    },
                )

            if active_err in {"rules_snapshot_unavailable", "rules_snapshot_corrupted"}:
                fb_verdict, _ = check_snapshot(last_verified_snapshot, pinned_fallback_sha256)
                if fb_verdict is not None:
                    if fb_verdict == "reject":
                        return (
                            False,
                            "origin_rejected_by_fallback_rules",
                            {"dispatch_allowed": False, "effects": 0},
                        )
                    return (
                        True,
                        "allow_with_verified_fallback",
                        {
                            "dispatch_allowed": True,
                            "fallback_used": True,
                            "rejected_active_reason": active_err,
                            "effects": 1,
                        },
                    )

            return False, active_err, {"dispatch_allowed": False, "effects": 0}

        origin = "https://api.example.com"
        existing_binding = {"binding_id": "tofu-existing-81", "origin": origin, "revoked": False}
        valid_snap = {"rules_version": "unicode-16.0.0-psl-pinned-1", "origins": {origin: "accept"}}
        valid_sha = snapshot_sha256(valid_snap)
        reject_fb = {"rules_version": "unicode-16.0.0-psl-pinned-0", "origins": {origin: "reject"}}
        reject_fb_sha = snapshot_sha256(reject_fb)
        corrupted_snap = {"rules_version": "unicode-16.0.0-psl-pinned-1", "origins": {origin: "accept"}, "tampered": True}
        ambiguous_snap = {"rules_version": "unicode-16.0.0-psl-pinned-2", "origins": {origin: "ambiguous"}}
        ambiguous_sha = snapshot_sha256(ambiguous_snap)

        # Baseline: valid pinned snapshot allows; update outage keeps pinned snapshot with warning.
        ok, reason, meta = evaluate_existing_binding(
            existing_binding,
            request_origin=origin,
            active_snapshot=valid_snap,
            pinned_active_sha256=valid_sha,
            last_verified_snapshot=None,
            pinned_fallback_sha256=None,
        )
        self.assertEqual((ok, reason, meta["dispatch_allowed"], meta["staleness_warning"]), (True, "allow", True, False))
        ok, reason, meta = evaluate_existing_binding(
            existing_binding,
            request_origin=origin,
            active_snapshot=valid_snap,
            pinned_active_sha256=valid_sha,
            last_verified_snapshot=None,
            pinned_fallback_sha256=None,
            update_unavailable=True,
        )
        self.assertEqual(
            (ok, reason, meta["dispatch_allowed"], meta["staleness_warning"]),
            (True, "allow_with_staleness_warning", True, True),
        )

        # Negative: unavailable or corrupted snapshot without intact fallback blocks even existing binding.
        for label, act_snap, act_sha, exp_reason in (
            ("unavailable_no_fallback", None, valid_sha, "rules_snapshot_unavailable"),
            ("corrupted_sha_no_fallback", corrupted_snap, valid_sha, "rules_snapshot_corrupted"),
        ):
            with self.subTest(case=label):
                ok, reason, meta = evaluate_existing_binding(
                    existing_binding,
                    request_origin=origin,
                    active_snapshot=act_snap,
                    pinned_active_sha256=act_sha,
                    last_verified_snapshot=None,
                    pinned_fallback_sha256=None,
                )
                self.assertEqual((ok, reason, meta["dispatch_allowed"], meta["effects"]), (False, exp_reason, False, 0))

        # Negative: corrupted active snapshot claiming "accept" cannot bypass a rejecting verified fallback.
        ok, reason, meta = evaluate_existing_binding(
            existing_binding,
            request_origin=origin,
            active_snapshot=corrupted_snap,
            pinned_active_sha256=valid_sha,
            last_verified_snapshot=reject_fb,
            pinned_fallback_sha256=reject_fb_sha,
        )
        self.assertEqual((ok, reason, meta["dispatch_allowed"], meta["effects"]), (False, "origin_rejected_by_fallback_rules", False, 0))

        # Negative: both active and fallback corrupted fail closed.
        ok, reason, meta = evaluate_existing_binding(
            existing_binding,
            request_origin=origin,
            active_snapshot=corrupted_snap,
            pinned_active_sha256=valid_sha,
            last_verified_snapshot=corrupted_snap,
            pinned_fallback_sha256=reject_fb_sha,
        )
        self.assertEqual((ok, reason, meta["dispatch_allowed"], meta["effects"]), (False, "rules_snapshot_corrupted", False, 0))

        # Negative: ambiguous rule entry fails closed even when an older accepting fallback exists.
        ok, reason, meta = evaluate_existing_binding(
            existing_binding,
            request_origin=origin,
            active_snapshot=ambiguous_snap,
            pinned_active_sha256=ambiguous_sha,
            last_verified_snapshot=valid_snap,
            pinned_fallback_sha256=valid_sha,
        )
        self.assertEqual((ok, reason, meta["dispatch_allowed"], meta["effects"]), (False, "rules_snapshot_ambiguous", False, 0))

        # Fallback to intact verified snapshot records rejection of corrupted active snapshot.
        ok, reason, meta = evaluate_existing_binding(
            existing_binding,
            request_origin=origin,
            active_snapshot=corrupted_snap,
            pinned_active_sha256=valid_sha,
            last_verified_snapshot=valid_snap,
            pinned_fallback_sha256=valid_sha,
        )
        self.assertEqual(
            (ok, reason, meta["fallback_used"], meta["rejected_active_reason"]),
            (True, "allow_with_verified_fallback", True, "rules_snapshot_corrupted"),
        )

        # Revoked binding and parser divergence stay denied regardless of intact snapshots.
        ok, reason, meta = evaluate_existing_binding(
            dict(existing_binding, revoked=True),
            request_origin=origin,
            active_snapshot=valid_snap,
            pinned_active_sha256=valid_sha,
            last_verified_snapshot=valid_snap,
            pinned_fallback_sha256=valid_sha,
        )
        self.assertEqual((ok, reason, meta["dispatch_allowed"], meta["effects"]), (False, "binding_revoked", False, 0))
        ok, reason, meta = evaluate_existing_binding(
            existing_binding,
            request_origin=origin,
            active_snapshot=valid_snap,
            pinned_active_sha256=valid_sha,
            last_verified_snapshot=valid_snap,
            pinned_fallback_sha256=valid_sha,
            contract_accepts_origin=False,
        )
        self.assertEqual(
            (ok, reason, meta["dispatch_allowed"], meta["effects"]),
            (False, "parser_divergence_or_origin_mismatch", False, 0),
        )


if __name__ == "__main__":
    unittest.main()
