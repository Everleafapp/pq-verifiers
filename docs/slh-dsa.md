# SLH-DSA (FIPS 205) on the EVM

`src/slh-dsa/SlhDsaSha2.sol` verifies SLH-DSA signatures for the two SHA2 parameter sets of security category 1,
**SLH-DSA-SHA2-128s** and **SLH-DSA-SHA2-128f**, as standardised in
[FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) (August 2024). It accepts all 84 NIST ACVP
sigVer cases for those sets and 16 signatures made by OpenSSL 3.5.

## Feasibility: why these two sets

SLH-DSA verification is nothing but hashing: about 2,100 hash calls for 128s and 6,100 for 128f. What decides
whether it is affordable on the EVM is whether those hashes are cheap there.

| Parameter sets | Hash used by F, H, T_l, H_msg | On the EVM | Here |
|---|---|---|---|
| SHA2-128s, SHA2-128f | SHA-256 (MGF1-SHA-256 for H_msg) | SHA-256 precompile at `0x02`: 60 + 12 per word, plus a 100-gas warm call | yes |
| SHA2-192s/f, SHA2-256s/f | SHA-256 for F, **SHA-512** for H, T_l and H_msg | no SHA-512 precompile; SHA-512 in EVM code costs thousands of gas per block | no |
| SHAKE-128s/f ... SHAKE-256s/f | **SHAKE256** | `KECCAK256` is Keccak-256 with the original padding and a fixed 32-byte output, so it cannot compute SHAKE; the Keccak-f[1600] permutation in EVM code costs thousands of gas per call | no |

Measured with the SHA-256 precompile, one F call costs about 390 gas in total, so:

| Set | Signature | Hash calls (about) | Verify gas (mean of 8 OpenSSL vectors) | Fits in one transaction? |
|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 7,856 B | 2,100 | 827,447 | yes: about 0.95M gas with calldata |
| SLH-DSA-SHA2-128f | 17,088 B | 6,100 | 2,380,894 | yes: about 2.7M gas with calldata |

Both fit easily under block gas limits and under Ethereum's per-transaction cap of 2^24 = 16,777,216 gas
(EIP-7825). A multi-step verifier (splitting FORS and the hypertree layers over several transactions, storing the
intermediate root) is therefore not needed for these sets, and none is provided. It would become relevant for the
SHAKE or 192/256 sets with an in-EVM Keccak-f or SHA-512.

## Interfaces

```solidity
import {SlhDsaSha2} from "pq-verifiers/src/slh-dsa/SlhDsaSha2.sol";

SlhDsaSha2.Params memory p = SlhDsaSha2.sha2_128s(); // or sha2_128f()

// Pure SLH-DSA (Algorithm 24): M' = 0x00 || |ctx| || ctx || M
bool ok = SlhDsaSha2.verify(p, pk, message, ctx, sig);

// HashSLH-DSA (Algorithm 25) with a caller-supplied pre-hash: M' = 0x01 || |ctx| || ctx || OID || PH(M)
bool ok2 = SlhDsaSha2.verifyPreHashed(p, pk, oid, ph, ctx, sig);

// slh_verify_internal (Algorithm 20) over an already formatted M'
bool ok3 = SlhDsaSha2.verifyInternal(p, pk, mPrime, sig);
```

- `pk` is the 32-byte public key `PK.seed || PK.root` as one `bytes32`.
- `ctx` is at most 255 bytes; a longer one returns false.
- A signature whose length is not exactly 7,856 (128s) or 17,088 (128f) bytes returns false. Any invalid
  signature returns false; nothing reverts except running out of gas.
- `verifyPreHashed` does not hash the message: the caller passes `PH(M)` and the DER OID of the hash function.
  The signature binds both, so this is safe as long as the contract computed (or trusts) `PH(M)` for the message it
  means. With SHA-256 as the pre-hash the contract can compute it itself with the precompile.

## How it is built

- n = 16-byte values are kept left-aligned in 32-byte words.
- The 22-byte compressed address ADRSc (FIPS 205 section 11.2) is a 176-bit integer
  `layer << 168 | tree << 104 | type << 96 | keypair << 64 | chain/height << 32 | hash/index`, shifted into place
  with one `mstore`.
- `F`, `H` and `T_l` hash `PK.seed || 0^48 || ADRSc || input` with one `staticcall` to the SHA-256 precompile and keep
  the first 16 bytes. The 64-byte first block (seed and padding) is the same for every call; the precompile cannot
  resume from a midstate, so each call hashes it again.
- `H_msg` is MGF1-SHA-256 over `R || PK.seed || SHA-256(R || PK.seed || PK.root || M')`.
- The WOTS+ chain loop (about 85 % of all hashes) is inlined with the address word kept pre-shifted; this cut 11 %
  off the verify gas (929k to 827k for 128s).

## Vectors

| Source | Cases | What |
|---|---|---|
| NIST ACVP-Server v1.1.0.43, `SLH-DSA-sigVer-FIPS205` | 42 per set (6 valid) | pure with context, pre-hash with 12 hash functions, internal; invalid: modified message, R, FORS or hypertree part, signature one byte long or short |
| OpenSSL 3.5.5 via Node 24 (`script/gen-slh-dsa.mjs`) | 8 per set | valid pure signatures on 32-byte messages, half with a context |

Fuzz tests flip one random bit anywhere in an OpenSSL signature (all refused), try every other length, and the
OpenSSL tests also change the message, context, PK.seed, PK.root and parameter set.

## Comparison

A public FIPS 205 verifier for SLH-DSA-SHA2-128-24 (a parameter set from the SP 800-230 draft, with fewer
signatures per key and smaller signatures, not one of the FIPS 205 sets) reports about 142k gas; Keccak-based
SPHINCS+ variants tuned for the EVM report 39k to 204k. See [falcon-mldsa.md](falcon-mldsa.md) for the sources.
Those designs trade standard compliance for gas; this library implements the standard sets unchanged.
