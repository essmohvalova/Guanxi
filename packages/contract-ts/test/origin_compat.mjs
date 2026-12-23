import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { URL, domainToASCII, domainToUnicode, fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const corpusPath = path.join(root, "fixtures/epic32/origin_compat_corpus.json");

const REQUIRED_KEYS = [
  "category",
  "expected_origin",
  "expected_verdict",
  "id",
  "input",
  "psl_note",
  "reason",
  "standard_ref",
];

const SPECIAL_TLDS = new Set([
  "localhost",
  "local",
  "internal",
  "localdomain",
  "onion",
  "arpa",
  "test",
  "invalid",
]);

const DISALLOWED_UNICODE_RE =
  /[\p{Cf}\p{Cc}\p{Cn}\p{Zs}\p{Zl}\p{Zp}\p{Co}\u034F\u115F\u1160\u17B4\u17B5\u2065\u2800\u3002\u3164\uFE00-\uFE0F\uFF0E\uFF61\uFFA0\uFFFC\uFFFD\uFDD0-\uFDEF\u{1D159}\u{E0100}-\u{E01EF}]/u;

// Known gaps of the `evaluateWithNodeReference` wrapper over Node.js `node:url` (UTS #46)
// relative to strict RFC 5892/5893 — NOT raw `node:url` behavior alone.
// No runtime TypeScript origin validator exists in packages/contract-ts (src/index.ts is types-only).
const EXPECTED_NODE_GAPS = new Map([
  ["ORG-054", { mode: "always", reason: "RFC 5892 App. A.3 CONTEXTO (U+00B7 outside l·l)" }],
  ["ORG-055", { mode: "always", reason: "RFC 5892 App. A.4 CONTEXTO (U+0375)" }],
  ["ORG-056", { mode: "always", reason: "RFC 5892 App. A.7 CONTEXTO (U+30FB)" }],
  ["ORG-057", { mode: "version_dependent", reason: "RFC 5892 App. A.8/A.9 + RFC 5893 §2 Rule 1" }],
  ["ORG-062", { mode: "always", reason: "RFC 5892 DISALLOWED symbol U+2764 (So)" }],
  ["ORG-065", { mode: "version_dependent", reason: "RFC 5893 §2 Rules 5-6 (a+U+05D0)" }],
]);

// Explicit expected observation table for host-dependent node:url outputs across Node 22/24/26.
// Returning unchanged ASCII ("xn--...") is NEVER treated as proof of IDNA validity.
const NODE_URL_OBSERVATION_TABLE = [
  {
    id: "ORG-059",
    host: "xn--kha.example",
    decodedUnicode: "\u017F.example",
    allowedDomainToASCII: new Set(["", "xn--kha.example", "s.example"]),
    allowedDomainToUnicode: new Set(["", "xn--kha.example", "\u017F.example", "s.example"]),
    mustRejectReason: "RFC 5892 DISALLOWED CaseFolding U+017F (long s -> 's')",
  },
  {
    id: "ORG-060",
    host: "xn--sba.example",
    decodedUnicode: "\u00B5.example",
    allowedDomainToASCII: new Set(["", "xn--sba.example", "xn--mxa.example"]),
    allowedDomainToUnicode: new Set(["", "xn--sba.example", "\u00B5.example", "\u03BC.example"]),
    mustRejectReason: "RFC 5892 DISALLOWED CaseFolding U+00B5 (micro sign -> U+03BC)",
  },
  {
    id: "ORG-061",
    host: "xn--oce.example",
    decodedUnicode: "\u13F8.example",
    allowedDomainToASCII: new Set(["", "xn--oce.example", "xn--gce.example"]),
    allowedDomainToUnicode: new Set(["", "xn--oce.example", "\u13F8.example", "\u13F0.example"]),
    mustRejectReason: "RFC 5892 DISALLOWED CaseFolding U+13F8 (Cherokee small -> U+13F0)",
  },
  {
    id: "ORG-063",
    host: "xn--zva.example",
    decodedUnicode: "\u0378.example",
    allowedDomainToASCII: new Set(["", "xn--zva.example"]),
    allowedDomainToUnicode: new Set(["", "xn--zva.example", "\u0378.example"]),
    mustRejectReason: "RFC 5892 UNASSIGNED U+0378 (General Category Cn)",
  },
  {
    id: "ORG-051",
    host: "xn--1ug.example",
    decodedUnicode: "\u200D.example",
    allowedDomainToASCII: new Set(["", "xn--1ug.example"]),
    allowedDomainToUnicode: new Set(["", "xn--1ug.example", "\u200D.example"]),
    mustRejectReason: "RFC 5892 App. A.2 CONTEXTJ standalone ZWJ (U+200D, Cf)",
  },
  {
    id: "ORG-052",
    host: "xn--0ug.example",
    decodedUnicode: "\u200C.example",
    allowedDomainToASCII: new Set(["", "xn--0ug.example"]),
    allowedDomainToUnicode: new Set(["", "xn--0ug.example", "\u200C.example"]),
    mustRejectReason: "RFC 5892 App. A.1 CONTEXTJ standalone ZWNJ (U+200C, Cf)",
  },
];

function hasDisallowedUnicodeScalar(str) {
  if (DISALLOWED_UNICODE_RE.test(str)) {
    return true;
  }
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    if (cp === undefined || (cp >= 0xd800 && cp <= 0xdfff) || (cp & 0xfffe) === 0xfffe) {
      return true;
    }
  }
  return false;
}

function hasUndecodedALabel(rawHost, decodedHost) {
  const rawLabels = rawHost.split(".");
  const decodedLabels = decodedHost.split(".");
  if (rawLabels.length !== decodedLabels.length) {
    return rawLabels.some((label) => label.startsWith("xn--"));
  }
  return rawLabels.some((label, idx) => label.startsWith("xn--") && decodedLabels[idx] === label);
}

function classifyNodeIdnaOutput(host, asciiOut, unicodeOut) {
  const asciiKind =
    asciiOut === ""
      ? "empty_reject"
      : asciiOut === host
        ? "unchanged_ascii_unverified"
        : "remapped";
  const unicodeKind =
    unicodeOut === ""
      ? "empty_reject"
      : unicodeOut === host
        ? "unchanged_ascii_unverified"
        : "decoded_or_remapped";
  return { asciiKind, unicodeKind };
}

function hasRfc5891InvalidHyphensOrLeadingMark(unicodeHost) {
  for (const label of unicodeHost.split(".")) {
    const chars = Array.from(label);
    if (
      label.startsWith("-") ||
      label.endsWith("-") ||
      (chars.length >= 4 && chars[2] === "-" && chars[3] === "-") ||
      /^\p{M}/u.test(label)
    ) {
      return true;
    }
  }
  return false;
}

function isIpLikeHost(host) {
  if (host.startsWith("[") || host.endsWith("]")) {
    return true;
  }
  const labels = host.split(".");
  return labels.every((label) => /^(?:\d+|0x[0-9a-f]+)$/i.test(label));
}

function hasSpecialTld(host) {
  const labels = host.split(".");
  const tld = labels[labels.length - 1] ?? "";
  return (
    SPECIAL_TLDS.has(tld) ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".in-addr.arpa") ||
    host.endsWith(".ip6.arpa") ||
    labels.length < 2
  );
}

// Wraps `node:url` with Guanxi canonical/policy/scalar/RFC 5891 checks; discrepancy counts
// measure this wrapper rather than raw `node:url` alone (e.g., .test/.invalid, :443, ORG-051/052/079/080).
function evaluateWithNodeReference(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    return { nodeCanonicalAccept: false, stage: "url_parse_error", decodedHost: null, asciiHost: null };
  }

  const authorityPrefix = "https://";
  if (!input.startsWith(authorityPrefix)) {
    return { nodeCanonicalAccept: false, stage: "non_canonical_scheme", decodedHost: null, asciiHost: null };
  }
  const authority = input.slice(authorityPrefix.length);
  if (
    authority.length === 0 ||
    /[\s/?#@\\[\]]/.test(authority) ||
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    url.origin !== input
  ) {
    return { nodeCanonicalAccept: false, stage: "non_canonical_authority_or_url", decodedHost: null, asciiHost: null };
  }

  const colonIdx = authority.indexOf(":");
  const rawHost = colonIdx === -1 ? authority : authority.slice(0, colonIdx);
  const rawPort = colonIdx === -1 ? null : authority.slice(colonIdx + 1);
  if (rawPort !== null) {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) {
      return { nodeCanonicalAccept: false, stage: "invalid_port_syntax", decodedHost: null, asciiHost: null };
    }
    const portNum = Number.parseInt(rawPort, 10);
    if (portNum <= 0 || portNum > 65535 || portNum === 443) {
      return { nodeCanonicalAccept: false, stage: "forbidden_port", decodedHost: null, asciiHost: null };
    }
  }

  if (
    rawHost.length === 0 ||
    rawHost.length > 253 ||
    rawHost.startsWith(".") ||
    rawHost.endsWith(".") ||
    !/^[a-z0-9.-]+$/.test(rawHost)
  ) {
    return { nodeCanonicalAccept: false, stage: "non_canonical_host", decodedHost: null, asciiHost: null };
  }
  if (isIpLikeHost(rawHost)) {
    return { nodeCanonicalAccept: false, stage: "ip_literal", decodedHost: null, asciiHost: null };
  }
  if (hasSpecialTld(rawHost)) {
    return { nodeCanonicalAccept: false, stage: "special_tld", decodedHost: null, asciiHost: null };
  }

  const rawLabels = rawHost.split(".");
  for (const label of rawLabels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-") ||
      (label.length >= 4 && label.slice(2, 4) === "--" && !label.startsWith("xn--")) ||
      (label.startsWith("xn--") && (label.length < 6 || label.length - 4 > 59))
    ) {
      return { nodeCanonicalAccept: false, stage: "invalid_raw_label", decodedHost: null, asciiHost: null };
    }
  }
  const tld = rawLabels[rawLabels.length - 1] ?? "";
  const isAlphaTld = tld.length >= 2 && /^[a-z]+$/.test(tld);
  const isPunycodeTld = tld.startsWith("xn--") && tld.length >= 6;
  if (!isAlphaTld && !isPunycodeTld) {
    return { nodeCanonicalAccept: false, stage: "invalid_tld", decodedHost: null, asciiHost: null };
  }

  const decodedHost = domainToUnicode(rawHost);
  const roundtripHost = domainToASCII(decodedHost);
  const asciiDirect = domainToASCII(rawHost);
  const hasEmptyBasicPrefix = rawLabels.some((label) => {
    if (!label.startsWith("xn--")) {
      return false;
    }
    const body = label.slice(4);
    return body.lastIndexOf("-") === 0;
  });
  const hasUndecoded = hasUndecodedALabel(rawHost, decodedHost);
  const hasLabelCountMismatch = decodedHost.split(".").length !== rawLabels.length;
  const hasDisallowedScalar = hasDisallowedUnicodeScalar(decodedHost);
  const hasNonNfc = decodedHost !== decodedHost.normalize("NFC");
  const hasRfc5891Violation = hasRfc5891InvalidHyphensOrLeadingMark(decodedHost);
  const hasUppercase = /[\p{Lu}\p{Lt}]/u.test(decodedHost);

  const rejected =
    asciiDirect !== rawHost ||
    roundtripHost !== rawHost ||
    decodedHost === "" ||
    hasEmptyBasicPrefix ||
    hasUndecoded ||
    hasLabelCountMismatch ||
    hasDisallowedScalar ||
    hasNonNfc ||
    hasRfc5891Violation ||
    hasUppercase;

  return {
    nodeCanonicalAccept: !rejected,
    stage: rejected ? "idna_or_unicode_rejected" : "accepted",
    decodedHost,
    asciiHost: asciiDirect,
  };
}

test("unified fixtures/epic32/origin_compat_corpus.json vs Node.js node:url reference", () => {
  const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
  assert.equal(corpus.schema_version, "1.0");
  assert.ok(Array.isArray(corpus.cases) && corpus.cases.length >= 60);

  const byId = new Map();
  const seenInputs = new Set();
  const discrepancies = [];

  for (const c of corpus.cases) {
    assert.deepEqual(
      Object.keys(c).sort(),
      REQUIRED_KEYS,
      `case ${c.id} must have exact 8 schema keys`,
    );
    assert.ok(!byId.has(c.id), `duplicate id ${c.id}`);
    assert.ok(!seenInputs.has(c.input), `duplicate input ${c.input}`);
    byId.set(c.id, c);
    seenInputs.add(c.input);

    const expectedAccept = c.expected_verdict !== "reject";
    if (expectedAccept) {
      assert.equal(c.expected_origin, c.input, `${c.id}: expected_origin must echo input`);
    } else {
      assert.equal(c.expected_origin, null, `${c.id}: rejected case must have null expected_origin`);
    }

    const res = evaluateWithNodeReference(c.input);
    if (res.nodeCanonicalAccept !== expectedAccept) {
      discrepancies.push({
        id: c.id,
        input: c.input,
        expectedAccept,
        nodeAccept: res.nodeCanonicalAccept,
        stage: res.stage,
        decodedHost: res.decodedHost,
        asciiHost: res.asciiHost,
      });
    }

    // Guaranteed invariants independent of host ICU RFC 5892/5893 strictness.
    if (expectedAccept) {
      assert.equal(
        res.nodeCanonicalAccept,
        true,
        `accepted vector ${c.id} (${c.input}) must pass Node reference: ${JSON.stringify(res)}`,
      );
    }
  }

  // Exact port semantics in WHATWG URL (proves why canonical contract rejects explicit :443).
  assert.equal(new URL(byId.get("ORG-001").input).origin, "https://api.example.com");
  assert.equal(new URL(byId.get("ORG-002").input).origin, "https://api.example.com:8443");
  assert.equal(new URL(byId.get("ORG-003").input).origin, "https://api.example.com");

  // Userinfo must be detected.
  assert.notEqual(new URL(byId.get("ORG-011").input).username, "");
  assert.notEqual(new URL(byId.get("ORG-012").input).password, "");
  assert.equal(new URL(byId.get("ORG-013").input).hostname, "evil.example.org");

  // Raw Unicode maps to canonical non-transitional Punycode; sharp-s stays distinct from "ss".
  assert.equal(new URL(byId.get("ORG-034").input).hostname, "xn--80aswg.xn--p1ai");
  assert.equal(new URL(byId.get("ORG-036").input).hostname, "xn--bcher-kva.example");
  assert.equal(new URL(byId.get("ORG-038").input).hostname, "xn--strae-oqa.example");
  assert.notEqual(
    new URL(byId.get("ORG-066").input).origin,
    new URL(byId.get("ORG-067").input).origin,
  );

  // Strict allowlist: prevent silent regressions outside declared RFC 5892/5893 Node gaps.
  const unexpectedDiscrepancies = discrepancies.filter((d) => !EXPECTED_NODE_GAPS.has(d.id));
  assert.deepEqual(
    unexpectedDiscrepancies,
    [],
    `unexpected Node reference discrepancies outside EXPECTED_NODE_GAPS: ${JSON.stringify(unexpectedDiscrepancies)}`,
  );
  for (const d of discrepancies) {
    assert.equal(
      d.expectedAccept === false && d.nodeAccept === true,
      true,
      `expected declared Node gap ${d.id} to be an over-permissive accept: ${JSON.stringify(d)}`,
    );
  }
  const observedGapIds = new Set(discrepancies.map((d) => d.id));
  const closedExpectedNodeGaps = [...EXPECTED_NODE_GAPS.keys()].filter(
    (id) => !observedGapIds.has(id),
  );

  // Explicit observation table + independent rejection invariants (never trusting unchanged ASCII).
  const observations = [];
  for (const entry of NODE_URL_OBSERVATION_TABLE) {
    const asciiOut = domainToASCII(entry.host);
    const unicodeOut = domainToUnicode(entry.host);
    assert.ok(
      entry.allowedDomainToASCII.has(asciiOut),
      `${entry.id} (${entry.host}): unexpected domainToASCII output ${JSON.stringify(asciiOut)}`,
    );
    assert.ok(
      entry.allowedDomainToUnicode.has(unicodeOut),
      `${entry.id} (${entry.host}): unexpected domainToUnicode output ${JSON.stringify(unicodeOut)}`,
    );
    const ref = evaluateWithNodeReference(`https://${entry.host}`);
    assert.equal(
      ref.nodeCanonicalAccept,
      false,
      `${entry.id} (${entry.host}) must be rejected independently of unchanged ASCII (${entry.mustRejectReason})`,
    );
    observations.push({
      id: entry.id,
      host: entry.host,
      domainToASCII: asciiOut,
      domainToUnicode: unicodeOut,
      mappedFromUnicode: domainToASCII(entry.decodedUnicode),
      ...classifyNodeIdnaOutput(entry.host, asciiOut, unicodeOut),
    });
  }

  // Independent scalar and undecoded A-label invariants regardless of host Node/Ada version.
  assert.equal(hasUndecodedALabel("xn--kha.example", "xn--kha.example"), true);
  assert.equal(hasUndecodedALabel("xn--sba.example", "xn--sba.example"), true);
  assert.equal(hasDisallowedUnicodeScalar("\u200D.example"), true);
  assert.equal(hasDisallowedUnicodeScalar("\u200C.example"), true);
  assert.equal(hasDisallowedUnicodeScalar("\u2067.example"), true);
  assert.equal(hasDisallowedUnicodeScalar("a\u3002b.example"), true);
  assert.equal(hasDisallowedUnicodeScalar("a\uE000.com"), true);
  assert.equal(hasDisallowedUnicodeScalar("a\u00A0.com"), true);
  assert.equal(hasDisallowedUnicodeScalar("a\u0080.com"), true);
  assert.equal(hasDisallowedUnicodeScalar("\u0378.example"), true);
  assert.equal(hasDisallowedUnicodeScalar("l\u00B7l.example"), false);

  console.log(
    JSON.stringify({
      suite: "origin_compat_node",
      node: process.version,
      icu: process.versions.icu ?? "unknown",
      unicode: process.versions.unicode ?? "unknown",
      metric_scope: "wrapper_over_node_url",
      ts_runtime_validator: "none (packages/contract-ts/src/index.ts is types-only)",
      total_cases: corpus.cases.length,
      discrepancies_vs_expected: discrepancies.length,
      discrepancy_ids: discrepancies.map((d) => d.id),
      closed_expected_node_gaps: closedExpectedNodeGaps,
      observations,
      discrepancies,
    }),
  );
});

test("regression: Cherokee U+13F0/U+13F8 and non-PVALID Lu singletons vs node:url", () => {
  // Kept separate from the 80-vector corpus so corpus size and baseline counts stay unchanged.
  // Verified 2026-12-23 on Node 22.23.2 / 24.21.0 / 26.9.0: both U+13F0.example and U+13F8.example
  // map via node:url domainToASCII to "xn--gce.example".
  assert.equal(domainToASCII("\u13F0.example"), "xn--gce.example");
  assert.equal(domainToASCII("\u13F8.example"), "xn--gce.example");

  // U+13F0 is Lu yet PVALID in RFC 5892 / IANA idna-tables-12.0.0 (13A0-13F5); the wrapper rejects
  // xn--gce.example via lowercase-only policy (matching Rust is_uppercase()).
  assert.equal(evaluateWithNodeReference("https://xn--gce.example").nodeCanonicalAccept, false);
  assert.equal(evaluateWithNodeReference("https://xn--oce.example").nodeCanonicalAccept, false);
  assert.equal(evaluateWithNodeReference("https://\u13F0.example").nodeCanonicalAccept, false);
  assert.equal(evaluateWithNodeReference("https://\u13F8.example").nodeCanonicalAccept, false);

  // Input-boundary Lu checks: U+212A/U+212B/U+2126 fail NFC stability; all four are Lu and must
  // be rejected before casefold/lowercasing.
  for (const [ch, aLabel, expectNonNfc] of [
    ["\u212A", "xn--62g.example", true],
    ["\u212B", "xn--72g.example", true],
    ["\u2126", "xn--22g.example", true],
    ["\u0130", "xn--bfa.example", false],
  ]) {
    assert.match(ch, /\p{Lu}/u);
    assert.equal(ch !== ch.normalize("NFC"), expectNonNfc);
    assert.equal(evaluateWithNodeReference(`https://${ch}.example`).nodeCanonicalAccept, false);
    assert.equal(evaluateWithNodeReference(`https://${aLabel}`).nodeCanonicalAccept, false);
  }
});
