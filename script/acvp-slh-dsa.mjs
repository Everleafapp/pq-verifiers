#!/usr/bin/env node
// Extract the SLH-DSA-SHA2-128s and -128f sigVer cases from NIST's ACVP-Server vectors.
//
// Source: https://github.com/usnistgov/ACVP-Server, release v1.1.0.43,
//         gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json (sha256 pinned below).
//
//   node script/acvp-slh-dsa.mjs               # downloads the pinned file
//   node script/acvp-slh-dsa.mjs <local.json>  # or reads a copy you already have
//
// Writes test/vectors/slh-dsa/sha2-128s.json and sha2-128f.json. Every case keeps its ACVP fields. For the
// HashSLH-DSA ("preHash") cases it adds the DER OID of the pre-hash and PH(M), computed here with node:crypto,
// because the contracts take the pre-hashed message (FIPS 205 section 10.2.2): hashing an 8 KiB message with SHA-3
// or SHA-512 inside the EVM is out of scope. No dependencies.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const TAG = "v1.1.0.43";
const SOURCE = `https://raw.githubusercontent.com/usnistgov/ACVP-Server/${TAG}/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json`;
const SHA256 = "a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792";
const SETS = { "SLH-DSA-SHA2-128s": "sha2-128s", "SLH-DSA-SHA2-128f": "sha2-128f" };

// FIPS 205 Algorithm 23: OID 2.16.840.1.101.3.4.2.<suffix>, and PH's output (SHAKE128: 256 bits, SHAKE256: 512).
const PREHASH = {
  "SHA2-256": [0x01, "sha256"],
  "SHA2-384": [0x02, "sha384"],
  "SHA2-512": [0x03, "sha512"],
  "SHA2-224": [0x04, "sha224"],
  "SHA2-512/224": [0x05, "sha512-224"],
  "SHA2-512/256": [0x06, "sha512-256"],
  "SHA3-224": [0x07, "sha3-224"],
  "SHA3-256": [0x08, "sha3-256"],
  "SHA3-384": [0x09, "sha3-384"],
  "SHA3-512": [0x0a, "sha3-512"],
  "SHAKE-128": [0x0b, "shake128", 32],
  "SHAKE-256": [0x0c, "shake256", 64],
};

const hx = (s) => "0x" + (s ?? "").toLowerCase();

const raw = process.argv[2] ? readFileSync(process.argv[2]) : Buffer.from(await (await fetch(SOURCE)).arrayBuffer());
const got = createHash("sha256").update(raw).digest("hex");
if (got !== SHA256) throw new Error(`sha256 mismatch: ${got}`);
const src = JSON.parse(raw.toString("utf8"));

const out = Object.fromEntries(Object.values(SETS).map((v) => [v, []]));
for (const g of src.testGroups) {
  const name = SETS[g.parameterSet];
  if (!name) continue;
  for (const t of g.tests) {
    const c = {
      tcId: t.tcId,
      tgId: g.tgId,
      interface: g.signatureInterface,
      preHash: g.preHash,
      testPassed: t.testPassed,
      reason: t.reason,
      pk: hx(t.pk),
      message: hx(t.message),
      context: hx(t.context),
      hashAlg: t.hashAlg,
      signature: hx(t.signature),
    };
    if (g.preHash === "preHash") {
      const [suffix, alg, len] = PREHASH[t.hashAlg];
      c.oid = "0x06096086480165030402" + suffix.toString(16).padStart(2, "0");
      const h = createHash(alg, len ? { outputLength: len } : undefined);
      c.ph = "0x" + h.update(Buffer.from(t.message, "hex")).digest("hex");
    }
    out[name].push(c);
  }
}

for (const [name, cases] of Object.entries(out)) {
  cases.sort((a, b) => a.tcId - b.tcId);
  const doc = {
    source: SOURCE,
    release: TAG,
    sha256: SHA256,
    vsId: src.vsId,
    algorithm: src.algorithm,
    mode: src.mode,
    revision: src.revision,
    count: cases.length,
    tests: cases,
  };
  writeFileSync(new URL(`../test/vectors/slh-dsa/${name}.json`, import.meta.url), JSON.stringify(doc, null, 1) + "\n");
  console.log(name, cases.length, "cases,", cases.filter((c) => c.testPassed).length, "valid");
}
