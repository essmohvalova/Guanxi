//! Epic #32 / Issue #81 origin compatibility corpus tests against the unchanged
//! `guanxi_contract::vault_ipc::is_canonical_https_origin` validator.
//!
//! No network access and no modification to the production validator. Discrepancies between the
//! ideal standard verdict (`expected_verdict`) and the Gate 1 pure-`std` subset are verified
//! strictly against `known_rust_gaps` in `fixtures/epic32/origin_compat_corpus.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use guanxi_contract::vault_ipc::is_canonical_https_origin;
use serde::Deserialize;
use serde_json::Value;

const REQUIRED_CASE_KEYS: [&str; 8] = [
    "category",
    "expected_origin",
    "expected_verdict",
    "id",
    "input",
    "psl_note",
    "reason",
    "standard_ref",
];

const REQUIRED_CATEGORIES: [&str; 12] = [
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
];

#[derive(Debug, Deserialize)]
struct OriginCorpus {
    schema_version: String,
    known_rust_gaps: BTreeMap<String, String>,
    cases: Vec<OriginCase>,
}

#[derive(Debug, Deserialize)]
struct OriginCase {
    id: String,
    category: String,
    standard_ref: String,
    input: String,
    expected_verdict: String,
    expected_origin: Option<String>,
    reason: String,
    psl_note: String,
}

#[derive(Debug, Deserialize)]
struct LegacyParityFixture {
    cases: Vec<LegacyParityCase>,
}

#[derive(Debug, Deserialize)]
struct LegacyParityCase {
    origin: String,
    expected_valid: bool,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_corpus() -> (Value, OriginCorpus) {
    let path = repo_root().join("fixtures/epic32/origin_compat_corpus.json");
    let raw = fs::read_to_string(&path).expect("read fixtures/epic32/origin_compat_corpus.json");
    let value: Value = serde_json::from_str(&raw).expect("parse corpus JSON value");
    let corpus: OriginCorpus = serde_json::from_value(value.clone()).expect("parse typed corpus");
    (value, corpus)
}

#[test]
fn origin_compat_corpus_schema_and_rust_baseline_gaps() {
    let (raw_value, corpus) = load_corpus();
    assert_eq!(corpus.schema_version, "1.0");
    assert!(
        corpus.cases.len() >= 60,
        "expected rich origin corpus (>= 60 vectors), got {}",
        corpus.cases.len()
    );

    let raw_cases = raw_value["cases"].as_array().expect("cases array");
    assert_eq!(raw_cases.len(), corpus.cases.len());

    let expected_keys: BTreeSet<&str> = REQUIRED_CASE_KEYS.into_iter().collect();
    let mut seen_ids = BTreeSet::new();
    let mut seen_inputs = BTreeSet::new();
    let mut seen_categories = BTreeSet::new();
    let mut actual_gaps = BTreeSet::new();

    for (raw_case, case) in raw_cases.iter().zip(corpus.cases.iter()) {
        let obj = raw_case.as_object().expect("case object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys, expected_keys,
            "case `{}` must contain exactly the 8 schema keys",
            case.id
        );
        assert!(
            seen_ids.insert(case.id.clone()),
            "duplicate case id `{}`",
            case.id
        );
        assert!(
            seen_inputs.insert(case.input.clone()),
            "duplicate case input `{}`",
            case.input
        );
        assert!(!case.standard_ref.trim().is_empty(), "empty standard_ref");
        assert!(!case.reason.trim().is_empty(), "empty reason");
        assert!(!case.psl_note.trim().is_empty(), "empty psl_note");
        seen_categories.insert(case.category.as_str());

        let expected_accept = match case.expected_verdict.as_str() {
            "accept" | "accept_with_risk_warning" => {
                assert_eq!(
                    case.expected_origin.as_deref(),
                    Some(case.input.as_str()),
                    "accepted case `{}` must echo canonical expected_origin",
                    case.id
                );
                true
            }
            "reject" => {
                assert!(
                    case.expected_origin.is_none(),
                    "rejected case `{}` must have expected_origin == null",
                    case.id
                );
                false
            }
            other => panic!("unknown expected_verdict `{other}` in `{}`", case.id),
        };

        let rust_actual = is_canonical_https_origin(&case.input);
        if rust_actual != expected_accept {
            assert!(
                corpus.known_rust_gaps.contains_key(&case.id),
                "unrecorded discrepancy in `{}` ({}): expected_accept={expected_accept}, rust_actual={rust_actual}",
                case.id,
                case.input
            );
            assert!(
                !expected_accept && rust_actual,
                "expected documented Rust gap `{}` to be an over-permissive accept (false negative)",
                case.id
            );
            actual_gaps.insert(case.id.clone());
        } else {
            assert!(
                !corpus.known_rust_gaps.contains_key(&case.id),
                "case `{}` is listed in known_rust_gaps but now matches expected_verdict; update corpus and ADR-0011",
                case.id
            );
        }
    }

    for category in REQUIRED_CATEGORIES {
        assert!(
            seen_categories.contains(category),
            "missing required corpus category `{category}`"
        );
    }

    let declared_gaps: BTreeSet<String> = corpus.known_rust_gaps.keys().cloned().collect();
    assert_eq!(
        actual_gaps, declared_gaps,
        "observed Rust discrepancies must match known_rust_gaps exactly"
    );

    println!(
        "origin_compat rust OK · cases={}, categories={}, known_rust_gaps={}",
        corpus.cases.len(),
        seen_categories.len(),
        actual_gaps.len()
    );
}

#[test]
fn origin_port_and_subdomain_isolation_invariants() {
    let (_, corpus) = load_corpus();
    let by_id: BTreeMap<&str, &OriginCase> =
        corpus.cases.iter().map(|c| (c.id.as_str(), c)).collect();

    let default_port = by_id["ORG-001"];
    let custom_port = by_id["ORG-002"];
    let explicit_443 = by_id["ORG-003"];
    assert!(is_canonical_https_origin(&default_port.input));
    assert!(is_canonical_https_origin(&custom_port.input));
    assert_ne!(default_port.expected_origin, custom_port.expected_origin);
    assert!(!is_canonical_https_origin(&explicit_443.input));

    // Distinct siblings sharing the same registrable domain must stay distinct origins.
    let api_com = by_id["ORG-001"];
    let admin_com = by_id["ORG-072"];
    assert_ne!(api_com.expected_origin, admin_com.expected_origin);

    let tenant_a_gh = by_id["ORG-073"];
    let tenant_b_gh = by_id["ORG-074"];
    assert_ne!(tenant_a_gh.expected_origin, tenant_b_gh.expected_origin);

    let app_uk = by_id["ORG-075"];
    let evil_uk = by_id["ORG-076"];
    assert_ne!(app_uk.expected_origin, evil_uk.expected_origin);

    // Non-transitional sharp-s must stay distinct from ASCII "ss".
    let sharp_s = by_id["ORG-066"];
    let ascii_ss = by_id["ORG-067"];
    assert!(is_canonical_https_origin(&sharp_s.input));
    assert!(is_canonical_https_origin(&ascii_ss.input));
    assert_ne!(sharp_s.expected_origin, ascii_ss.expected_origin);
}

#[test]
fn origin_compat_agrees_with_legacy_idna_parity_fixture() {
    let (_, corpus) = load_corpus();
    let legacy_path = repo_root().join("fixtures/idna_origin_parity.json");
    let legacy_raw = fs::read_to_string(&legacy_path).expect("read idna_origin_parity.json");
    let legacy: LegacyParityFixture =
        serde_json::from_str(&legacy_raw).expect("parse legacy parity fixture");

    let by_input: BTreeMap<&str, &OriginCase> =
        corpus.cases.iter().map(|c| (c.input.as_str(), c)).collect();

    let mut overlap = 0usize;
    for entry in &legacy.cases {
        assert_eq!(
            is_canonical_https_origin(&entry.origin),
            entry.expected_valid,
            "legacy parity mismatch for {}",
            entry.origin
        );
        if let Some(unified) = by_input.get(entry.origin.as_str()) {
            overlap += 1;
            let unified_accept = unified.expected_verdict != "reject";
            assert_eq!(
                unified_accept, entry.expected_valid,
                "polarity mismatch between legacy fixture and unified corpus for {} ({})",
                entry.origin, unified.id
            );
        }
    }
    assert!(
        overlap >= 15,
        "expected >= 15 overlapping vectors with legacy idna_origin_parity.json, got {overlap}"
    );
}

#[test]
fn cherokee_pvalid_uppercase_and_input_lu_singleton_regressions() {
    // Kept separate from the 80-vector corpus so corpus size and baseline counts stay unchanged.
    // Verified 2026-12-23 against IANA idna-tables-12.0.0 (13A0-13F5 PVALID, 13F8-13FD DISALLOWED)
    // and Unicode 16.0.0 IdnaMappingTable.txt (13A0..13F4 valid, 13F8 mapped -> 13F0).
    let cherokee_upper = '\u{13F0}';
    let cherokee_lower = '\u{13F8}';
    assert!(cherokee_upper.is_uppercase());
    assert!(!cherokee_lower.is_uppercase());
    assert!(cherokee_lower
        .to_lowercase()
        .eq(std::iter::once(cherokee_lower)));

    // U+13F0 (xn--gce.example) is PVALID in RFC 5892; origin.rs rejects it ONLY via its
    // lowercase-only policy (is_uppercase()). A pure RFC 5892 check without is_uppercase()
    // would accept it and diverge from origin.rs.
    assert!(!is_canonical_https_origin("https://xn--gce.example"));
    assert!(!is_canonical_https_origin("https://\u{13F0}.example"));

    // U+13F8 (xn--oce.example) is DISALLOWED in RFC 5892 and mapped -> U+13F0 in UTS #46 16.0.0;
    // current origin.rs accepts the A-label (known Gate 1 gap ORG-061), while raw Unicode fails.
    assert!(is_canonical_https_origin("https://xn--oce.example"));
    assert!(!is_canonical_https_origin("https://\u{13F8}.example"));

    // Non-PVALID / non-NFC-stable Lu scalars must be rejected before any casefold/lowercasing:
    // Kelvin sign (U+212A), Angstrom sign (U+212B, ORG-045), Ohm sign (U+2126), I dot (U+0130).
    for (ch, raw_origin, a_label_origin) in [
        (
            '\u{212A}',
            "https://\u{212A}.example",
            "https://xn--62g.example",
        ),
        (
            '\u{212B}',
            "https://\u{212B}.example",
            "https://xn--72g.example",
        ),
        (
            '\u{2126}',
            "https://\u{2126}.example",
            "https://xn--22g.example",
        ),
        (
            '\u{0130}',
            "https://\u{0130}.example",
            "https://xn--bfa.example",
        ),
    ] {
        assert!(
            ch.is_uppercase(),
            "expected U+{:04X} to be uppercase",
            u32::from(ch)
        );
        assert!(
            !is_canonical_https_origin(raw_origin),
            "expected raw input {raw_origin:?} to be rejected"
        );
        assert!(
            !is_canonical_https_origin(a_label_origin),
            "expected A-label {a_label_origin:?} to be rejected"
        );
    }
}
