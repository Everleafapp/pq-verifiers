# pq-verifiers

Solidity verifiers for hash-based, post-quantum signatures, tested against public vectors, with measured gas on
12 EVM chains.

| Library | Scheme | Vectors | Verify gas (mean) |
|---|---|---|---|
| [`LeafWotsFast`](src/wots/LeafWotsFast.sol) | Leaf WOTS+: keccak256, w = 16, 67 chains, height-12 tree of one-time keys | Quantum Kit 0.1.0, differential fuzz against [`LeafWots`](src/wots/LeafWots.sol) | 66,719 |
| [`MerkleAuthPath`](src/merkle/MerkleAuthPath.sol) | XMSS-style authentication paths, tweaked keccak (and plain) | Quantum Kit's full 4,096-leaf tree | 4,096 (height 12) |
| [`SlhDsaSha2`](src/slh-dsa/SlhDsaSha2.sol) | SLH-DSA-SHA2-128s (FIPS 205) | NIST ACVP-Server v1.1.0.43 sigVer (42 cases), OpenSSL 3.5.5 | 827,447 |
| [`SlhDsaSha2`](src/slh-dsa/SlhDsaSha2.sol) | SLH-DSA-SHA2-128f (FIPS 205) | NIST ACVP-Server v1.1.0.43 sigVer (42 cases), OpenSSL 3.5.5 | 2,380,894 |

Falcon-512 and ML-DSA are not implemented here; [docs/falcon-mldsa.md](docs/falcon-mldsa.md) compares the existing
Solidity verifiers (with their gas reproduced locally) and the precompile proposals.

> **Not audited.** Read [SECURITY.md](SECURITY.md) first. Hash-based signatures are believed to resist quantum
> computers; that is not the same as proven unbreakable. **A WOTS+ leaf is a one-time key and must never sign
> twice**: these libraries verify signatures, they do not track which leaves were used. That is the calling
> contract's job.

## Use

No dependencies. Copy `src/` or add the repository as a git submodule:

```sh
forge install Everleafapp/pq-verifiers
```

```solidity
import {LeafWotsFast} from "pq-verifiers/src/wots/LeafWotsFast.sol";
import {SlhDsaSha2} from "pq-verifiers/src/slh-dsa/SlhDsaSha2.sol";

// Leaf WOTS+: sig is bytes32[67] calldata, path bytes32[12] calldata.
require(!leafUsed[leafIndex], "leaf used");          // one-time keys: your contract tracks them
leafUsed[leafIndex] = true;
require(LeafWotsFast.verify(sig, digest, leafIndex, path, root, pubSeed, kind, epoch), "bad signature");

// SLH-DSA-SHA2-128s, pure, with a context string. pk = PK.seed || PK.root (32 bytes).
require(SlhDsaSha2.verify(SlhDsaSha2.sha2_128s(), pk, message, ctx, sig), "bad signature");
```

Per-scheme notes: [WOTS+](docs/wots-leaf.md), [Merkle paths](docs/merkle.md), [SLH-DSA](docs/slh-dsa.md),
[gas method](docs/gas.md).

## Test

```sh
forge test                         # 31 tests: vectors, differential and bit-flip fuzz, gas snapshots
FOUNDRY_PROFILE=ci forge test      # 2,000 fuzz runs
```

Vectors live in [`test/vectors`](test/vectors), each folder with a README naming its source, version and hash:

- `wots/`: Quantum Kit 0.1.0 signatures, the reference model's digits and leaves, and all 4,096 leaves of one tree.
- `slh-dsa/sha2-128{s,f}.json`: every SHA2-128s and SHA2-128f case of NIST's ACVP sigVer file for FIPS 205
  (ACVP-Server v1.1.0.43), extracted by `node script/acvp-slh-dsa.mjs`: pure with context strings, pre-hash with
  12 hash functions, and internal; valid and invalid.
- `slh-dsa/openssl-*.json`: signatures from OpenSSL 3.5.5 (`node script/gen-slh-dsa.mjs`).

## Gas

Execution gas is measured by Foundry (`snapshots/`). The transaction columns add the 21,000 base and calldata
(EIP-2028), and apply the EIP-7623 calldata floor where it is higher. A real contract adds its own storage work,
for one-time keys at least one write. Details and caveats: [docs/gas.md](docs/gas.md).

<!-- gas-local:start -->
| Scheme | Signature | Public key | Verify execution gas: mean (min to max) | Calldata | Tx gas, EIP-2028 | Tx gas with EIP-7623 floor |
|---|---|---|---|---|---|---|
| Leaf WOTS+ (keccak, w=16, h=12), `LeafWotsFast` | 2,144 B WOTS+ signature + 384 B auth path | 64 B (root + public seed) | 66,719 (59,923 to 77,512) | 2,724 B, 42,396 gas | 128,626 | 128,626 |
| SLH-DSA-SHA2-128s (FIPS 205), `SlhDsaSha2` | 7,856 B | 32 B (PK.seed + PK.root) | 827,447 (802,947 to 868,583) | 8,164 B, 127,516 gas | 951,463 | 951,463 |
| SLH-DSA-SHA2-128f (FIPS 205), `SlhDsaSha2` | 17,088 B | 32 B (PK.seed + PK.root) | 2,380,894 (2,318,169 to 2,429,633) | 17,380 B, 274,780 gas | 2,690,053 | 2,690,053 |
<!-- gas-local:end -->

### Per chain

Each chain's own node estimated the gas (`eth_estimateGas` with the harness injected by a state override; read-only,
nothing deployed). L2 data fees: OP Stack chains add an L1 data fee, here the oracle's upper bound for incompressible
data (signatures are random bytes); on Arbitrum Nitro chains the L1 share is part of the gas figure. Gas prices are
a single reading and move quickly, especially on L2s and in congestion. Re-run `node script/gas-table.mjs` for
current numbers; each run is kept in [`gas/`](gas).

<!-- gas-chains:start -->
<!-- gas-chains:end -->

## Layout

```text
src/merkle/MerkleAuthPath.sol   XMSS-style authentication paths
src/wots/LeafWots.sol           Leaf WOTS+ reference (plain Solidity)
src/wots/LeafWotsFast.sol       Leaf WOTS+ verifier (assembly)
src/slh-dsa/SlhDsaSha2.sol      SLH-DSA-SHA2-128s/128f (FIPS 205)
test/                           vector, fuzz and gas tests; harness contracts
script/                         vector extraction and generation, gas table
snapshots/                      measured gas and representative calldata
gas/                            raw per-chain data, one file per run
docs/                           one page per scheme, gas method, comparison
ci/github-actions.yml           CI workflow (copy to .github/workflows to enable)
```

## Credits

- The Leaf WOTS+ scheme, its verifier and vectors come from the Leaf Vault contracts and
  [Quantum Kit](https://github.com/Everleafapp/quantum-kit) (MIT).
- SLH-DSA test vectors: NIST [ACVP-Server](https://github.com/usnistgov/ACVP-Server). Specification: NIST FIPS 205.
- Comparison figures for Falcon and ML-DSA: ZKNOX ([ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON),
  [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM)), Fireblocks, and the EIP authors listed in
  [docs/falcon-mldsa.md](docs/falcon-mldsa.md). No third-party code is included.

## License

[MIT](LICENSE)
