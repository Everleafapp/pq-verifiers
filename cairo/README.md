# Cairo verifiers (Starknet)

`src/wots_poseidon.cairo` verifies Leaf WOTS+ over Poseidon: the signature scheme of the
[Starknet leaf account](https://github.com/Everleafapp/leaf-account-starknet). It is the same file as that
repository's `src/wots.cairo` at commit `06de461`. No dependencies beyond the Cairo core library.

| | |
|---|---|
| Hash | Starknet's Poseidon (Hades permutation), felt252 values |
| Chains | 66 (63 message digits of a felt + 3 checksum digits), w = 16 |
| Chain step | `poseidon_hash(x, tweak)`: one Hades permutation |
| Signature | 66 felts, plus an authentication path of h felts (h = 4 to 20) |
| Public key | root and a public seed below 2^176 |

Scheme details: [leaf-account-starknet/docs/SCHEME.md](https://github.com/Everleafapp/leaf-account-starknet/blob/main/docs/SCHEME.md).

```cairo
use pq_verifiers_cairo::wots_poseidon::verify;

// One-time keys: your contract must refuse a leaf that already signed, before any external call.
assert(leaf >= self.next_leaf.read(), 'leaf used');
self.next_leaf.write(leaf + 1);
assert(verify(sig, digest, leaf, path, root, pub_seed, epoch), 'bad signature');
```

`verify` returns false, never panics, for wrong lengths, a leaf outside the tree, a public seed of 176 bits or
more, an epoch of 2^24 or more, or a wrong signature.

## Test

```sh
cd cairo
scarb build
snforge test        # 13 tests: TypeScript signer vectors, tampering, ranges, benchmarks
```

The vectors are signatures from the leaf account's TypeScript signer (seed 0x22..22, height 4, epochs 0 and 2).

## Cost

L2 gas reported by snforge 0.64.1 (Scarb 2.22.0) for `tests/bench.cairo`, measured 2026-12-07, minus the
baseline test that only loads the signature (22,110 L2 gas):

| Case | L2 gas |
|---|---|
| Verify, a transaction-hash digest, height 4 | 2,688,322 |
| Verify, digest 0 (all digits 0: every message chain walks 15 steps, the most work) | 4,399,407 |
| Verify, digest P - 1 | 4,351,432 |
| One tree level (four levels: 34,408) | about 8,600 |

A random digest walks about half of each chain, so the first row is the typical cost and the second the worst. In a
real account the signature also travels as calldata and the account writes its leaf counter: on starknet-devnet
0.12.0, a leaf account transfer used 4.44 million L2 gas against 1.45 million for an ECDSA account doing the same
transfer, mean of six transfers each (raw data in the leaf account repository, `gas/devnet-2026-12-07.json`).

Falcon-512 on Starknet: [S2morrow](https://github.com/feltroidprime/s2morrow) verifies Falcon-512 in Cairo; its
README reports about 63,000 Cairo steps for a full verification, with 61-felt signatures. We have not measured it,
so it is not in the table. See [../docs/falcon-mldsa.md](../docs/falcon-mldsa.md).
