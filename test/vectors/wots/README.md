# Leaf scheme (WOTS+ keccak) vectors

Copied unchanged from [Everleafapp/quantum-kit](https://github.com/Everleafapp/quantum-kit) 0.1.0
(commit `7243f45`), MIT licensed:

| File here | Kit path | What it holds |
|---|---|---|
| `kit-wots.json` | `test/vectors/kit/wots.json` | 10 signatures (7 on main tree 0, 3 on guardian tree 1) with digest, leaf, auth path and root |
| `kit-leaves-0-0.txt` | `test/vectors/kit/leaves-0-0.txt` | all 4,096 leaves of main tree 0 of the same seed, one per line |
| `reference-wots.json` | `test/vectors/reference/wots.json` | 5 digests with their base-16 digits, signatures and leaves |
| `reference-tree.json` | `test/vectors/reference/tree.json` | a height-12 tree: root, sample leaves, auth paths and one signed digest |

The kit generates them from its TypeScript signer (`scripts/gen-wots-vectors.ts`); the reference files are the
vectors of the deployed Leaf Vault contracts. The seeds are public test seeds: never use them for funds.

SHA-256 of the files as copied:

```text
a5cbfd614d880e1795f11969dc7b74a4e7609ff8d9b9d116daa0f5c91440fce3  kit-leaves-0-0.txt
edc2c9defa6edb23ea13928a4bd2090ad804d73c4d0b03f705290af08661bb0e  kit-wots.json
d7dba90c1066a83ba1b254c792b54cce9cc06aad97f2571bc5673a75bea46add  reference-tree.json
162ef238ce59554a115ab501c4102de6ab31051a7000b29b4b3469f4951b78c9  reference-wots.json
```
