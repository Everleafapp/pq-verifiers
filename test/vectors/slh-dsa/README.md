# SLH-DSA (FIPS 205) vectors

From NIST's Automated Cryptographic Validation Protocol server,
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) release **v1.1.0.43**,
`gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json`
(SHA-256 `a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792`). ACVP-Server is a work of the US
government (public domain in the US; see its repository for terms).

`script/acvp-slh-dsa.mjs` downloads that file, checks the hash and keeps the two parameter sets this repository
verifies:

| File | Parameter set | Cases | Valid | Groups |
|---|---|---|---|---|
| `sha2-128s.json` | SLH-DSA-SHA2-128s | 42 | 6 | external/pure (tg 19), external/preHash (tg 20), internal (tg 31) |
| `sha2-128f.json` | SLH-DSA-SHA2-128f | 42 | 6 | external/pure (tg 1), external/preHash (tg 2), internal (tg 13) |

Each case keeps the ACVP fields (`tcId`, `testPassed`, `reason`, `pk`, `message`, `context`, `hashAlg`,
`signature`). PreHash cases also carry `oid` (the DER OID FIPS 205 puts in front of the digest) and `ph`, the
pre-hash of the message computed by the script with `node:crypto`. The verifiers take `ph` directly; they do not
hash the message with SHA-3, SHAKE or SHA-512 on chain.

The invalid cases cover a modified message, a modified R, FORS or hypertree part of the signature, and signatures one
byte too long or too short.

## OpenSSL vectors

`openssl-sha2-128s.json` and `openssl-sha2-128f.json` are signed by OpenSSL 3.5.5 (through `node:crypto` in
Node 24, `script/gen-slh-dsa.mjs`), an implementation independent of both ACVP and this repository: 8 valid
pure SLH-DSA signatures per set over 32-byte messages, half with an empty context. They are also the inputs of the
gas measurements, because a 32-byte digest is what a contract usually verifies. The keys were discarded.
