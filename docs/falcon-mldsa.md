# Lattice signatures (Falcon, ML-DSA) and other on-chain work

This repository does **not** implement Falcon-512 or ML-DSA. Good, MIT-licensed Solidity verifiers for both
already exist, and an independent port would add audit surface without adding much. This page compares them, the
precompile proposals, and other hash-based verifiers, with sources. Sources were read on 2026-12-06; gas figures
from others are their own claims unless the "reproduced here" column says otherwise.

## Sizes

| Scheme | Public key | Signature | Standard |
|---|---|---|---|
| Leaf WOTS+ (this repo) | 64 B (root + public seed) | 2,144 B + 384 B auth path, one-time per leaf | none (Leaf scheme, see wots-leaf.md) |
| SLH-DSA-SHA2-128s (this repo) | 32 B | 7,856 B | FIPS 205 |
| SLH-DSA-SHA2-128f (this repo) | 32 B | 17,088 B | FIPS 205 |
| Falcon-512 | 897 B | 666 B | Falcon round 3 specification; NIST is standardising it as FN-DSA (FIPS 206) |
| ML-DSA-44 | 1,312 B | 2,420 B | FIPS 204 |

## Solidity verifiers: verify gas (execution of the verify call, no 21,000 base, no calldata)

| Verifier | Scheme / variant | Claimed by authors | Reproduced here | License | Source |
|---|---|---|---|---|---|
| `LeafWotsFast` (this repo) | Leaf WOTS+, keccak, h = 12 | | 66,719 mean | MIT | `src/wots/` |
| `SlhDsaSha2` (this repo) | SLH-DSA-SHA2-128s | | 827,447 mean | MIT | `src/slh-dsa/` |
| `SlhDsaSha2` (this repo) | SLH-DSA-SHA2-128f | | 2,380,894 mean | MIT | `src/slh-dsa/` |
| ZKNOX ETHFALCON `ZKNOX_falcon` | Falcon-512, NIST (SHAKE256 hash-to-point), compacted key and signature | 3.8M | 3,685,937 | MIT | [ZKNoxHQ/ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) `5d60fa1` |
| ZKNOX ETHFALCON `ZKNOX_ethfalcon` | Falcon-512 with keccak in place of SHAKE (not NIST-compatible) | 1.4M | 1,335,213 | MIT | same |
| ZKNOX ETHFALCON, KAT input | unpacking a standard NIST key and signature into the compacted form | "add 900K" | 944,714 | MIT | same |
| ZKNOX ETHFALCON, experimental branches | Falcon-512 NIST, `ZKNOX_falcon8` | 447,047 | not run | MIT | branches `exp/pq-verifier-gas`, `exp/falcon1024` |
| ZKNOX ETHDILITHIUM `ZKNOX_dilithium` | ML-DSA-44, NIST (SHAKE) | 8.1M | 8,091,428 | MIT | [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM) `f9f4fe1` |
| ZKNOX ETHDILITHIUM `ZKNOX_ethdilithium` | ML-DSA-44 with keccak (not NIST-compatible) | 4.9M | 4,824,582 | MIT | same |
| ZKNOX ETHDILITHIUM, experimental | ML-DSA-44 NIST / keccak, packed verifier | 1,196,707 / 847,709 | not run | MIT | branch `exp/packed-verifier` |
| Fireblocks `evm-ml-dsa-verifier` | ML-DSA-44 | 1,226,311 (key publication once: about 4.11M) | not run | MIT text | [fireblocks-labs/evm-ml-dsa-verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier) `cca262b` |
| SPHINCs- (N. Consigny) | FIPS 205 SLH-DSA-SHA2-128-24 (SP 800-230 draft set, not a FIPS 205 set) | about 142k | not run | MIT (main code) | [nconsigny/SPHINCS-](https://github.com/nconsigny/SPHINCS-) `61b63f1` |
| SPHINCs- | Keccak SPHINCS+ variants tuned for the EVM (C7, C12, C13, leanSphincs) | 39k to 204k | not run | MIT (main code) | same |

"Reproduced here": the repository's own benchmark test (`forge test test/Benchmarks.t.sol`, resp.
`test/benchmarks.t.sol`) run at the commit shown with Forge 1.7.1 and each repository's own compiler settings, and
the verifier call's gas read from `--gas-report`. The ETHDILITHIUM key is a stored, pre-expanded key read from a
contract (about 22 KB by our reading of its deploy layout), not the 1,312-byte standard encoding; the ETHFALCON
figures take the key in NTT form and the signature in the compacted form, and standard encodings need the
conversion measured in the KAT row first.

Two things to keep apart when comparing:

- **NIST-compatible or not.** The keccak variants (ETHFALCON, ETHDilithium, Keccak SPHINCS+) are cheaper because
  they swap SHAKE for the EVM's native hash. A signature made by a standard Falcon or ML-DSA library, a hardware
  key or an HSM will not verify under them. Both SLH-DSA sets in this repository are standard: OpenSSL signatures
  verify unchanged.
- **Execution versus transaction.** All figures above leave out the 21,000 base and calldata. Calldata favours
  lattice schemes: 666 B or 2,420 B against 7,856 B for SLH-DSA-SHA2-128s. Under EIP-7623 a data-heavy transaction
  pays at least 10 gas per zero byte and 40 per non-zero byte of calldata, which for random-looking signature bytes
  means about 314k gas floor for a 7,856-byte signature alone, compared with 127k at the EIP-2028 rate. The README's
  transaction column applies whichever is higher.

## Starknet

Starknet accounts are contracts, so any of these schemes can be an account signer there. Figures are L2 gas or
Cairo steps, not EVM gas.

| Verifier | Scheme | Claimed by authors | Measured here | Source |
|---|---|---|---|---|
| `wots_poseidon` (this repo, `cairo/`) | Leaf WOTS+ over Poseidon, one-time per leaf | | 2,688,322 L2 gas (worst digest 4,399,407), snforge 0.64.1 | `cairo/src/` |
| S2morrow `falcon` | Falcon-512 (round 3), Poseidon hash-to-point | about 63,000 Cairo steps for a full verify | not run | [feltroidprime/s2morrow](https://github.com/feltroidprime/s2morrow) `4eff9ab` |

starknet.js 11 ships a `Falcon512Signer` for the S2morrow account. A Falcon key signs many messages; a WOTS+ leaf
signs once, so a WOTS+ account needs a leaf counter on-chain and a ledger in the signer. Sources read 2026-12-07.

## Security assumptions differ

Hash-based schemes (WOTS+, SLH-DSA) rely only on properties of the hash function. Falcon and ML-DSA rely on the
hardness of structured lattice problems (NTRU lattices, Module-LWE/SIS). Both families are believed to resist
quantum computers; neither is "proven unbreakable". Hash-based signatures are large; lattice signatures are small
but need more arithmetic, which is why they are expensive in EVM code and cheap as precompiles.

## Precompile proposals (all drafts, none scheduled for a fork)

| EIP | What | Proposed gas | Status (2026-12-06) | Authors |
|---|---|---|---|---|
| [EIP-7619](https://eips.ethereum.org/EIPS/eip-7619) | Falcon-512 verification precompile | 1,465 + 6 per 32-byte word of input | Draft | E. Pacheco Pedraza, M. Allende, D. Lopez Leon |
| [EIP-8052](https://eips.ethereum.org/EIPS/eip-8052) | Falcon precompile (hash-to-point with SHAKE256 or a keccak PRNG, plus core) | 1,000 + 2,000 = 3,000 | Draft, requires EIP-7932 | R. Dubois, S. Masson, A. Sanso, M. van der Wijden, K. Wedderburn, Z. Zhang, N. Consigny |
| [EIP-8051](https://eips.ethereum.org/EIPS/eip-8051) | ML-DSA verification precompile (NIST and keccak variants, pre-expanded key) | 4,500 | Draft, requires EIP-7932 | R. Dubois, S. Masson |
| [EIP-8355](https://eips.ethereum.org/EIPS/eip-8355) | ML-DSA-44/65/87 precompiles from the standard key | 6,500 / 9,000 / 13,500 base | Draft | D. Ferrin |
| [EIP-7885](https://eips.ethereum.org/EIPS/eip-7885) | NTT precompile (building block for lattice verifiers) | 600 per transform in the specification (its own analysis table gives other per-scheme figures) | Draft | R. Dubois, S. Masson, Y. H. Lee |
| [EIP-7932](https://eips.ethereum.org/EIPS/eip-7932) | Secondary signature algorithms framework | 3,000 base for its recovery precompile | Draft | J. Kempton |

No EIP proposes an SLH-DSA precompile; with SHA-256 already a precompile, SLH-DSA-SHA2 is verifiable today at the
cost shown in the README.

## Other hash-based verifiers seen

| Project | What | Claimed gas | License | Source |
|---|---|---|---|---|
| QVault | WOTS+C-128 / WOTS+ under a depth-10 tree, keccak | 30,587 verify (93,588 transaction); 47,795 for the tree variant | AGPL-3.0 | [regitxx/qvault](https://github.com/regitxx/qvault) |
| @luxfi/lamport | Lamport one-time signatures, keccak | 163,848 (optimised verify) | BSD-3-Clause (npm metadata) | npm `@luxfi/lamport` 1.0.2 |
| poqeth | WOTS+, XMSS, SPHINCS+, MAYO on the EVM (paper) | not checked | no license file | [eprint 2025/091](https://eprint.iacr.org/2025/091) |

No code from any of these projects is included in this repository; they are cited for comparison only.
