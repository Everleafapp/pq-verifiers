# Leaf WOTS+ (keccak256, w = 16, height-12 tree)

`src/wots/LeafWots.sol` (readable reference) and `src/wots/LeafWotsFast.sol` (assembly, the one to call) verify the
signature scheme of the Leaf Vault: Winternitz one-time signatures (WOTS+) over keccak256, with 4,096 one-time keys
per tree committed to by a Merkle root. The signer side is [Quantum Kit](https://github.com/Everleafapp/quantum-kit)
(TypeScript); its `docs/SCHEME.md` is the full specification. This page is the verifier's view.

## Parameters

| | |
|---|---|
| Hash | keccak256, n = 32 bytes, untruncated |
| Winternitz parameter | w = 16: a 32-byte digest is 64 base-16 digits plus 3 checksum digits, 67 chains of 15 steps |
| Signature | 67 x 32 = 2,144 bytes, plus a 12 x 32 = 384-byte authentication path |
| Public data | the tree root and a 32-byte public seed (plus the tree's kind and epoch numbers) |
| Tree | height 12, 4,096 leaves |

Every hash is a tweakable hash `keccak256(pubSeed || adrs || data)`; `adrs` is one 32-byte word naming the hash's
role and position (`type << 248 | kind << 240 | epoch << 208 | a << 176 | b << 160 | c << 144`):

| type | what | a | b | c |
|---|---|---|---|---|
| 0 | chain step | leaf | chain (0..66) | step (0..14) |
| 1 | leaf: the 67 chain ends compressed | leaf | | |
| 2 | tree node | node index at its height | height (1..12) | |

The tweaks mean a hash computed for one position cannot stand in for another, which is what keeps multi-target
attacks (searching many chain positions at once) at the cost of attacking a single one.

## Verifying

```text
digits(d)  = the 64 nibbles of d (high first), then the 3 base-16 digits of csum = sum(15 - digit)
pk_i'      = chain(sig_i, from step digits_i to step 14)
leaf'      = H(adrs type 1, pk_0' || ... || pk_66')
root'      = leaf' hashed up the authentication path (MerkleAuthPath, tweaked)
accept iff root' == root
```

A wrong signature never reverts. It recovers a different leaf and root, and `verify` returns false. `verify` also
returns false for a leaf index of 4,096 or more, a kind above 255 or an epoch above 2^32 - 1, because those would
spill into neighbouring address fields.

## API

```solidity
import {LeafWotsFast} from "pq-verifiers/src/wots/LeafWotsFast.sol";

bool ok = LeafWotsFast.verify(sig, digest, leafIndex, path, root, pubSeed, kind, epoch);
// sig: bytes32[67] calldata, path: bytes32[12] calldata
```

`leafFromSig` and `rootFromPath` are exposed separately for contracts that store leaves rather than roots.

## What the verifier does not do

- **It does not stop key reuse.** Each leaf is a one-time key: two signatures from the same leaf on different
  digests can let anyone forge a signature on some other digests from that leaf (for each chain, the values from
  the lower of the two revealed positions onward are public, and the checksum only partly protects against that). The calling contract must record which leaves have
  been used and refuse them again; the Leaf Vault keeps a strictly increasing leaf counter for this.
- **It does not decide what the digest means.** Bind the chain id, the contract address, a nonce or leaf index and
  a deadline into the digest you sign, or a signature can be replayed elsewhere.
- It does not check that `pubSeed` and `root` belong together; store them together.

## Gas

`LeafWotsFast` started as a copy of the verifier inside the deployed Leaf Vault (`LeafVerifier.sol`, MIT). Two
changes, both checked against the reference on the Quantum Kit vectors and fuzzed signatures:

| Version | Mean verify gas over 64 random digests | Min | Max |
|---|---|---|---|
| `LeafWots` (plain Solidity reference) | 247,599 | 221,952 | 288,422 |
| Leaf Vault `LeafVerifier.sol`, as deployed | 86,100 | 77,152 | 100,142 |
| `LeafWotsFast` | 66,719 | 59,923 | 77,512 |

1. Four chain steps per loop iteration, then the 0 to 3 remaining: the loop's compare, jump and counter update
   cost about as much as the two `mstore`s of a step, and they run about 500 times per signature.
2. The checksum is summed in parallel lanes (nibble pairs into bytes, bytes into 16-bit lanes, one multiply to add
   the lanes) instead of a 64-iteration loop.

The number of chain steps depends on the digest: the all-zero digest needs the most (111k gas), `0xff..ff` the
fewest (25k gas). A real digest is a hash, so its digits are uniform and the mean above is the typical cost. These
are execution gas of the external call; see the README for whole-transaction and per-chain costs.
