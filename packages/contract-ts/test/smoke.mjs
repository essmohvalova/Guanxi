import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const fixturePath = path.join(root, "fixtures/golden/contract_v0_1_smoke.json");
const tsSourcePath = path.join(root, "packages/contract-ts/src/index.ts");

const fixture = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
const tsSource = fs.readFileSync(tsSourcePath, "utf8");

assert.equal(fixture.contract_version, "0.1.0-alpha");
assert.equal(fixture.schema_namespace, "guanxi.v1");
assert.equal(fixture.ports.length, 9);
assert.ok(tsSource.includes(fixture.contract_version), "TS stub missing fixture contract_version");
assert.ok(tsSource.includes(fixture.schema_namespace), "TS stub missing fixture schema_namespace");

console.log("contract smoke OK · fixture count, version, namespace");
