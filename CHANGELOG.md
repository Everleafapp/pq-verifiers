# Changelog

## 0.2.0 (2026-12-07)

- `LeafWotsValidator`: an ERC-7579 validator module for Leaf WOTS+ (4,096 one-time keys per tree, per-account leaf
  counter keyed by `msg.sender`, rotation to a new tree, ERC-1271 refused). 12 tests inside OpenZeppelin Contracts
  5.7.0 `AccountERC7579` (pinned submodule, test-only), run with `FOUNDRY_PROFILE=erc7579`.
- ERC-7562 checks: storage touched during validation is only the account's associated slots; no banned opcodes in
  the module's bytecode.
- Halmos 0.3.3 property checks (`test/halmos/`): length, range and install guards, isolation between accounts,
  rotation rules, WOTS+ checksum digits.
- Gas: 82,697 (first leaf) and 76,223 (next leaf) for the account's `validateUserOp` frame.

## 0.1.1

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
