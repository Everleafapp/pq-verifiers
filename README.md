# pq-verifiers

Solidity verifiers for hash-based, post-quantum signatures, tested against public vectors, with measured gas on
12 EVM chains. A Cairo verifier for Starknet is in [`cairo/`](cairo).

| Library | Scheme | Vectors | Verify gas (mean) |
|---|---|---|---|
| [`LeafWotsFast`](src/wots/LeafWotsFast.sol) | Leaf WOTS+: keccak256, w = 16, 67 chains, height-12 tree of one-time keys | Quantum Kit 0.1.0, differential fuzz against [`LeafWots`](src/wots/LeafWots.sol) | 66,719 |
| [`MerkleAuthPath`](src/merkle/MerkleAuthPath.sol) | XMSS-style authentication paths, tweaked keccak (and plain) | Quantum Kit's full 4,096-leaf tree | 4,096 (height 12) |
| [`SlhDsaSha2`](src/slh-dsa/SlhDsaSha2.sol) | SLH-DSA-SHA2-128s (FIPS 205) | NIST ACVP-Server v1.1.0.43 sigVer (42 cases), OpenSSL 3.5.5 | 827,447 |
| [`SlhDsaSha2`](src/slh-dsa/SlhDsaSha2.sol) | SLH-DSA-SHA2-128f (FIPS 205) | NIST ACVP-Server v1.1.0.43 sigVer (42 cases), OpenSSL 3.5.5 | 2,380,894 |
| [`wots_poseidon`](cairo/src/wots_poseidon.cairo) (Cairo, Starknet) | Leaf WOTS+ over Poseidon: w = 16, 66 chains, trees of height 4 to 20 | TypeScript signer of [leaf-account-starknet](https://github.com/Everleafapp/leaf-account-starknet) | 2,688,322 L2 gas (worst digest 4,399,407) |

An ERC-7579 validator module, [`LeafWotsValidator`](src/erc7579/LeafWotsValidator.sol), puts Leaf WOTS+ behind any
modular smart account (ERC-7579 / ERC-4337): tested inside OpenZeppelin's `AccountERC7579`, checked against the
ERC-7562 storage and opcode rules, with Halmos property checks. About 76,000–83,000 gas per validation; see
[docs/erc7579.md](docs/erc7579.md).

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

git submodule update --init lib/openzeppelin-contracts
FOUNDRY_PROFILE=erc7579 forge test # 12 tests: the validator module inside a real ERC-7579 account
halmos --match-contract LeafWotsValidatorHalmos --loop 100 --default-bytes-lengths 0,32,2559,2561 --solver-timeout-assertion 120000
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
Measured 2026-12-06T15:09:06Z by `node script/gas-table.mjs`: gas price from `eth_gasPrice`, token prices from CoinGecko, one verify transaction per scheme (gas from `eth_estimateGas` with the harness placed by a state override). Prices move by the minute; rerun the script for today's numbers.

| Chain | Gas price (gwei) | Native token (USD) | Leaf WOTS+ | SLH-DSA-SHA2-128s | SLH-DSA-SHA2-128f | Notes |
|---|---|---|---|---|---|---|
| Elysium | 0.500 | HYPE $61.97 | 129,719 gas<br>$0.0040 | 960,182 gas<br>$0.030 | 2,712,570 gas<br>$0.084 | Arbitrum Nitro: L1 cost is inside the gas estimate (L1 part now 0 / 0 / 0 gas) |
| BNB Chain | 0.0500 | BNB $452 | 129,719 gas<br>$0.0029 | 960,182 gas<br>$0.022 | 2,712,570 gas<br>$0.061 | - |
| HyperEVM | 0.236 | HYPE $61.97 | 129,719 gas<br>$0.0019 | 960,182 gas<br>$0.014 | 2,712,570 gas<br>$0.040 | - |
| Base | 0.00604 | ETH $1421 | 129,719 gas + L1 fee<br>$0.0012 | 960,182 gas + L1 fee<br>$0.0085 | 2,712,570 gas + L1 fee<br>$0.024 | OP Stack: L1 data fee (oracle upper bound) included |
| Robinhood Chain | 0.0200 | ETH $1421 | 130,007 gas<br>$0.0037 | 961,005 gas<br>$0.027 | 2,714,323 gas<br>$0.077 | Arbitrum Nitro: L1 cost is inside the gas estimate (L1 part now 287 / 813 / 1,731 gas) |
| Arbitrum One | 0.0204 | ETH $1421 | 129,719 gas<br>$0.0038 | 960,182 gas<br>$0.028 | 2,712,570 gas<br>$0.079 | Arbitrum Nitro: L1 cost is inside the gas estimate (L1 part now 0 / 0 / 0 gas) |
| Avalanche C-Chain | 7.54 | AVAX $5.61 | 149,333 gas<br>$0.0063 | 960,182 gas<br>$0.041 | 2,712,570 gas<br>$0.115 | - |
| Arc | 30.00 | USDC $1.000 | 129,719 gas<br>$0.0039 | 960,182 gas<br>$0.029 | 2,712,570 gas<br>$0.081 | - |
| Monad | 102.00 | MON $0.0076 | 129,518 gas<br>$0.00010 | 960,009 gas<br>$0.00075 | 2,712,386 gas<br>$0.0021 | - |
| X Layer | 0.0200 | OKB $73.36 | 129,719 gas<br>$0.00019 | 960,182 gas<br>$0.0014 | 2,712,570 gas<br>$0.0040 | OP Stack: L1 data fee (oracle upper bound) included, 0 at this reading |
| Stable | 1.13 | USDT0 $0.999 | 128,626 gas<br>$0.00014 | 951,463 gas<br>$0.0011 | 2,690,053 gas<br>$0.0030 | - |
| MegaETH | 0.00100 | ETH $1421 | 1,208,066 gas + L1 fee<br>$0.0017 | 3,586,021 gas + L1 fee<br>$0.0052 | 7,700,063 gas + L1 fee<br>$0.011 | OP Stack: L1 data fee (oracle upper bound) included; MegaETH has its own gas schedule: its estimate is several times the Ethereum figure, at a far lower price per gas |

- Leaf WOTS+: cheapest Monad ($0.00010), most expensive Avalanche C-Chain ($0.0063)
- SLH-DSA-SHA2-128s: cheapest Monad ($0.00075), most expensive Avalanche C-Chain ($0.041)
- SLH-DSA-SHA2-128f: cheapest Monad ($0.0021), most expensive Avalanche C-Chain ($0.115)
<!-- gas-chains:end -->

## Starknet (Cairo)

[`cairo/`](cairo) is a separate Scarb package with the WOTS+ Poseidon verifier used by the Starknet leaf account.
Starknet charges L2 gas instead of EVM gas, so its numbers are not comparable with the tables above; see
[cairo/README.md](cairo/README.md) for the measured cost and the account-level comparison with an ECDSA account.

```sh
cd cairo && snforge test           # 13 tests
```

## Layout

```text
src/merkle/MerkleAuthPath.sol   XMSS-style authentication paths
src/wots/LeafWots.sol           Leaf WOTS+ reference (plain Solidity)
src/wots/LeafWotsFast.sol       Leaf WOTS+ verifier (assembly)
src/slh-dsa/SlhDsaSha2.sol      SLH-DSA-SHA2-128s/128f (FIPS 205)
src/erc7579/LeafWotsValidator.sol  ERC-7579 validator module (Leaf WOTS+, one-time leaf counter per account)
lib/openzeppelin-contracts      test-only: a real ERC-7579 account (git submodule, v5.7.0)
test/                           vector, fuzz and gas tests; harness contracts; erc7579/ and halmos/ suites
script/                         vector extraction and generation, gas table
snapshots/                      measured gas and representative calldata
gas/                            raw per-chain data, one file per run
docs/                           one page per scheme, gas method, comparison
cairo/                          Starknet: WOTS+ over Poseidon (Scarb package, snforge tests)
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
