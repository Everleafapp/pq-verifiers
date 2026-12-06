#!/usr/bin/env node
// Signs fresh SLH-DSA-SHA2-128s/128f test vectors with OpenSSL (through node:crypto, Node >= 24 built on
// OpenSSL >= 3.5), as an implementation independent of this repository's verifier and of the ACVP files.
//
//   node script/gen-slh-dsa.mjs
//
// Writes test/vectors/slh-dsa/openssl-sha2-128s.json and openssl-sha2-128f.json: per set, 8 signatures over 32-byte
// messages (the usual case on chain: a digest), half with an empty context and half with a short one. The keys are
// thrown away; signatures are randomised (hedged), so each run gives different but equally valid files.
import { generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";
import { writeFileSync } from "node:fs";
import process from "node:process";

const hex = (b) => "0x" + Buffer.from(b).toString("hex");
for (const set of ["sha2-128s", "sha2-128f"]) {
  const tests = [];
  for (let i = 0; i < 8; i++) {
    const { publicKey, privateKey } = generateKeyPairSync(`slh-dsa-${set}`);
    const spki = publicKey.export({ format: "der", type: "spki" });
    const pk = spki.subarray(spki.length - 32); // SubjectPublicKeyInfo ends with the 32-byte PK.seed || PK.root
    const message = randomBytes(32);
    const context = i % 2 ? Buffer.from(`pq-verifiers/${i}`) : Buffer.alloc(0);
    const signature = sign(null, message, { key: privateKey, context });
    if (!verify(null, message, { key: publicKey, context }, signature)) throw new Error("openssl rejects its own signature");
    tests.push({ pk: hex(pk), message: hex(message), context: hex(context), signature: hex(signature) });
  }
  const doc = {
    note: "Signed by OpenSSL through node:crypto (script/gen-slh-dsa.mjs). Pure SLH-DSA, all valid. Keys discarded.",
    parameterSet: { "sha2-128s": "SLH-DSA-SHA2-128s", "sha2-128f": "SLH-DSA-SHA2-128f" }[set],
    openssl: process.versions.openssl,
    node: process.versions.node,
    count: tests.length,
    tests,
  };
  writeFileSync(new URL(`../test/vectors/slh-dsa/openssl-${set}.json`, import.meta.url), JSON.stringify(doc, null, 1) + "\n");
  console.log(set, tests.length, "signatures");
}
