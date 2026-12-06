# Security

Please report vulnerabilities to **leaf@everleaf-app.xyz**. Do not open a public issue for a vulnerability.

## Status

**Not audited.** These libraries are tested against public vectors (Quantum Kit, NIST ACVP, OpenSSL) and fuzzed,
but no third party has reviewed them. Do not protect value with them that you cannot afford to lose.

## What the verifiers guarantee, and what they do not

- `verify` returns true only for a signature that the scheme accepts for exactly the inputs given. It never reverts
  on a bad signature; it returns false. Out-of-range arguments return false (or revert in the clearly documented
  `MerkleAuthPath.root*` helpers).
- **One-time keys must never be reused.** A Leaf WOTS+ leaf signs once. The verifier cannot know whether a leaf was
  used before: the calling contract must record each leaf it accepts and refuse it afterwards, before any external
  call. Signing two different digests with one leaf can let others forge signatures from that leaf.
- SLH-DSA keys are stateless and may sign many messages (up to 2^64 signatures per key for these parameter sets), but
  the signer's randomness and implementation still matter; use a reviewed signing library.
- **Bind the context into what is signed.** Include the chain id, the verifying contract, a nonce or leaf index and
  an expiry in the signed digest (or the SLH-DSA context string), or a valid signature can be replayed on another
  chain, contract or call.
- **Store public keys with integrity.** The verifiers trust the `root`, `pubSeed` and `pk` you pass them.
- `SlhDsaSha2.verifyPreHashed` trusts the pre-hash it is given; compute it from the message yourself.

## Post-quantum is not "unbreakable"

Hash-based signatures rest on well-studied properties of keccak256 and SHA-256 (preimage and second-preimage
resistance), which are believed to hold against quantum computers with Grover's algorithm halving the security
level: SLH-DSA-SHA2-128s/f targets NIST category 1 (comparable to AES-128), and the Leaf scheme uses 256-bit
hashes. "Believed" is the honest word: no signature scheme is proven secure outright, and implementations can have
bugs that the mathematics does not.

## Scope

In scope: everything under `src/`. The test harnesses, scripts and generated vectors are tooling.
