# Merkle authentication paths (XMSS style)

`src/merkle/MerkleAuthPath.sol` recomputes a tree root from one leaf and its authentication path, the way XMSS,
the Leaf scheme and the hypertree layers of SLH-DSA do. The path is bottom first: `path[h]` is the sibling at
height `h`, and bit `h` of the leaf index says whether the running node is the left (0) or right (1) child.

```text
node_0 = leaf
node_{h+1} = bit h of index == 0 ? Hash(h + 1, index >> (h + 1), node_h, path[h])
                                  : Hash(h + 1, index >> (h + 1), path[h], node_h)
root = node_height
```

## Two node hashes

| Function | Node hash | Use it for |
|---|---|---|
| `rootTweaked`, `rootTweakedCalldata`, `verifyTweaked` | `keccak256(pubSeed \|\| adrs \|\| left \|\| right)`, adrs = `2 << 248 \| kind << 240 \| epoch << 208 \| j << 176 \| h << 160` | Leaf-scheme trees, and any hash-based signature tree |
| `rootPlain` | `keccak256(left \|\| right)` | trees of already domain-separated leaves where a weaker multi-target bound is acceptable |

The tweaked hash binds every node to its tree (public seed, kind, epoch), its height and its position, so an
attacker who wants a second preimage for some node gains nothing from the number of nodes in the tree or in other
trees: each target has to be attacked on its own. The plain variant gives up that property; it is here for
comparison and for allow-list style trees, and no signature scheme in this repository uses it.

SLH-DSA's trees use their own SHA-256 tweakable hash (compressed address, 16-byte nodes) and are computed inside
`SlhDsaSha2` rather than through this library.

## Range checks

The address word has 32 bits for the node index, 32 for the epoch and 8 for the kind. `rootTweaked*` revert on a
height above 32, a leaf index with bits at or above the height, or a kind or epoch wider than its field, because
such values would alias another tree's address words. `verifyTweaked` returns false for the same inputs instead
of reverting. A wrong sibling or leaf never reverts; it simply yields another root.

## Tests

- `test_fullTreeFromKitLeaves` builds Quantum Kit's whole main tree from its 4,096 leaves and gets the kit's root.
- Every kit and reference authentication path reaches its root, through the memory and the calldata variants.
- Fuzz: the assembly calldata variant equals the Solidity one for heights 0 to 32; changing any sibling, the leaf or
  one index bit changes the root; out-of-range inputs are refused.

Gas (`snapshots/merkle.json`, one external call including ABI decoding): 4,096 for a height-12 path and 9,356 for
height 32 with `rootTweakedCalldata`; a level is one 128-byte keccak256 plus three `mstore`s (address word and the two children).
