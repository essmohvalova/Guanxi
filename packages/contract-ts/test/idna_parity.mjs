import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { domainToASCII, domainToUnicode } from "node:url";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "../../..");
const parityPath = path.join(root, "fixtures/idna_origin_parity.json");

function extractHost(origin) {
  assert.ok(origin.startsWith("https://"), `expected https:// origin: ${origin}`);
  const authority = origin.slice("https://".length);
  const colonIdx = authority.indexOf(":");
  return colonIdx === -1 ? authority : authority.slice(0, colonIdx);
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

test("shared fixtures/idna_origin_parity.json matches Node.js IDNA + Unicode NFC parity", () => {
  const fixture = JSON.parse(fs.readFileSync(parityPath, "utf8"));
  assert.ok(Array.isArray(fixture.cases) && fixture.cases.length > 0);

  let idnaValidCount = 0;
  let idnaInvalidCount = 0;

  for (const c of fixture.cases) {
    const host = extractHost(c.origin);
    if (c.kind === "idna_valid") {
      assert.equal(c.expected_valid, true, `idna_valid case must expect valid=true: ${c.origin}`);
      idnaValidCount += 1;
      const decoded = domainToUnicode(host);
      assert.equal(
        decoded,
        c.expected_unicode_host,
        `expected Node domainToUnicode(${host}) == ${c.expected_unicode_host} (${c.note})`,
      );
      assert.notEqual(
        decoded,
        host,
        `valid IDN host ${host} must decode to Unicode (${c.note})`,
      );
      assert.equal(
        decoded,
        decoded.normalize("NFC"),
        `valid IDN host ${host} must be in Unicode NFC (${c.note})`,
      );
      assert.equal(
        hasRfc5891InvalidHyphensOrLeadingMark(decoded),
        false,
        `valid IDN host ${host} must satisfy RFC 5891 hyphen/leading-mark rules (${c.note})`,
      );
      const roundtrip = domainToASCII(decoded);
      assert.equal(
        roundtrip,
        host,
        `valid IDN host ${host} must round-trip cleanly via domainToASCII (${c.note})`,
      );
    } else if (c.kind === "idna_invalid") {
      assert.equal(c.expected_valid, false, `idna_invalid case must expect valid=false: ${c.origin}`);
      idnaInvalidCount += 1;
      const decoded = domainToUnicode(host);
      const roundtrip = domainToASCII(decoded);
      // Verify Node rejects the A-label via UTS #46 domainToUnicode/domainToASCII,
      // standard JS Unicode NFC normalization, or RFC 5891 CheckHyphens/leading-mark rules
      // (WHATWG URL domainToUnicode uses CheckHyphens=false, whereas RFC 5891 rejects edge/3-4 hyphens).
      const rejected =
        decoded === host ||
        roundtrip !== host ||
        decoded !== decoded.normalize("NFC") ||
        hasRfc5891InvalidHyphensOrLeadingMark(decoded);
      assert.ok(
        rejected,
        `expected Node IDNA / NFC / RFC 5891 checks to reject ${host} (${c.note}), got decoded=${JSON.stringify(decoded)} roundtrip=${JSON.stringify(roundtrip)}`,
      );
    } else if (c.kind === "ascii_valid") {
      assert.equal(c.expected_valid, true, `ascii_valid case must expect valid=true: ${c.origin}`);
      assert.equal(domainToASCII(host), host, `ASCII host ${host} must stay canonical`);
      assert.equal(domainToUnicode(host), host, `ASCII host ${host} must stay ASCII`);
    } else if (c.kind === "policy_invalid") {
      assert.equal(c.expected_valid, false);
    } else {
      assert.fail(`unknown parity fixture kind: ${c.kind}`);
    }
  }

  assert.ok(idnaValidCount >= 8, "expected >= 8 positive IDNA parity cases");
  assert.ok(idnaInvalidCount >= 10, "expected >= 10 negative IDNA parity cases");
});
