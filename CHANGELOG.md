# Changelog

## Unreleased

- `cairo/`: Leaf WOTS+ over Poseidon verifier for Starknet (from the leaf account), TypeScript signer vectors,
  tampering and range tests, L2 gas benchmarks (2,688,322 L2 gas for a transaction-hash digest, height 4).
- `docs/falcon-mldsa.md`: a Starknet section (S2morrow Falcon-512, not measured here).

## First public version

- `MerkleAuthPath`: tweaked (XMSS-style, keccak) and plain authentication path roots, memory and calldata variants.
- `LeafWots`: readable reference verifier for the Leaf WOTS+ scheme (keccak, w = 16, height-12 tree).
- `LeafWotsFast`: the Leaf Vault's assembly verifier with range checks, four chain steps per loop turn and a
  parallel checksum; mean verify gas 66,719 (the deployed version: 86,100).
- `SlhDsaSha2`: FIPS 205 SLH-DSA-SHA2-128s and -128f verification (pure, pre-hashed, internal) on the SHA-256
  precompile; mean verify gas 827,447 (128s) and 2,380,894 (128f).
- Vectors: Quantum Kit 0.1.0 (Leaf WOTS+), NIST ACVP-Server v1.1.0.43 (SLH-DSA sigVer), OpenSSL 3.5.5 (SLH-DSA).
- Gas tooling: Foundry snapshots, `script/gas-table.mjs` for per-chain costs on 12 EVM chains.
- Docs per scheme, gas methodology, comparison with Falcon and ML-DSA work.
