// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title LeafWotsFast
/// @notice The Leaf WOTS+ verifier in assembly, over calldata: the library a contract should call. It computes exactly
///         what LeafWots (the readable reference) computes; the tests check both on the Quantum Kit vectors and on
///         fuzzed signatures, digests, indices and trees.
/// @dev Derived from LeafVerifier.sol, the verifier inside the deployed Leaf Vault contracts (MIT, Everleaf). Changes
///      from that file: the library name, a `verify` that also refuses a kind above 255 or an epoch above 2^32 - 1
///      (they would alias other address fields; the vault only ever passes in-range values), and the gas work
///      described in docs/wots-leaf.md.
///
///      Parameters: n = 32 bytes, w = 16, 67 chains of 15 steps, tree height 12. Every hash is tweaked:
///      H(pubSeed, adrs, data) = keccak256(pubSeed || adrs || data), adrs = type << 248 | kind << 240 | epoch << 208
///      | a << 176 | b << 160 | c << 144 (type 0 chain step: a = leaf, b = chain, c = step; type 1 leaf: a = leaf;
///      type 2 node: a = node index, b = height). Nothing reverts on a bad signature: it yields a different root.
library LeafWotsFast {
    /// @notice Hash output size in bytes (keccak256, untruncated).
    uint256 internal constant N = 32;
    /// @notice Winternitz parameter and its log2. Literals, because inline assembly reads them.
    uint256 internal constant LOG_W = 4;
    uint256 internal constant W = 16;
    /// @notice Message digits (256 / LOG_W), checksum digits (enough base-W digits for LEN1 * (W - 1)), chains.
    uint256 internal constant LEN1 = 64;
    uint256 internal constant LEN2 = 3;
    uint256 internal constant LEN = 67;
    uint256 private constant W1 = 15; // W - 1, the last chain step
    uint256 private constant LEAF_INPUT = 0x8a0; // 0x40 + LEN * 0x20: pubSeed | leaf adrs | pk_0 .. pk_{LEN-1}
    /// @notice Tree height and leaf count.
    uint256 internal constant HEIGHT = 12;
    uint256 internal constant LEAVES = 4096;

    uint256 internal constant KIND_MAIN = 0;
    uint256 internal constant KIND_GUARDIAN = 1;

    uint256 private constant STEP = 0x1000000000000000000000000000000000000; // 1 << 144: one chain step in adrs
    uint256 private constant T_LEAF = 0x0100000000000000000000000000000000000000000000000000000000000000; // 1 << 248
    uint256 private constant NIB = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
    uint256 private constant LANE16 = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
    uint256 private constant ONES16 = 0x0001000100010001000100010001000100010001000100010001000100010001;
    uint256 private constant T_NODE = 0x0200000000000000000000000000000000000000000000000000000000000000; // 2 << 248

    /// @notice The base-W digits a digest is signed as: LEN1 message digits (most significant first), then the LEN2
    ///         checksum digits of sum(W - 1 - digit).
    function digits(bytes32 digest) internal pure returns (uint256[LEN] memory d) {
        uint256 csum;
        for (uint256 i; i < LEN1; ++i) {
            uint256 x = (uint256(digest) >> (256 - LOG_W * (i + 1))) & W1;
            d[i] = x;
            csum += W1 - x;
        }
        for (uint256 j; j < LEN2; ++j) {
            d[LEN1 + j] = (csum >> (LOG_W * (LEN2 - 1 - j))) & W1;
        }
    }

    /// @notice The leaf a signature recovers for `digest`. Equal to the signer's real leaf only if the signature is valid.
    /// @param sig The LEN chain values, each at the position of its digit.
    /// @param leafIndex Must be below LEAVES (the caller checks).
    function leafFromSig(
        bytes32[LEN] calldata sig,
        bytes32 digest,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch,
        uint256 leafIndex
    ) internal pure returns (bytes32 leaf) {
        assembly ("memory-safe") {
            // Scratch above the free memory pointer, never allocated:
            //   m        : pubSeed | adrs | x                        (one chain step = keccak256(m, 0x60))
            //   m + 0x60 : pubSeed | leaf adrs | pk_0 .. pk_{LEN-1}  (the leaf = keccak256(m + 0x60, LEAF_INPUT))
            let m := mload(0x40)
            mstore(m, pubSeed)
            mstore(add(m, 0x60), pubSeed)
            let pre := or(or(shl(240, kind), shl(208, epoch)), shl(176, leafIndex))
            let ma := add(m, 0x20)
            let mx := add(m, 0x40)

            // Checksum sum(15 - digit) = 960 - sum of the 64 nibbles, summed in parallel lanes: nibble pairs into
            // bytes (<= 30), byte pairs into 16-bit lanes (<= 60), then one multiply adds all 16 lanes into the top
            // lane (every partial sum is <= 960, so no lane carries into the next).
            let x1 := add(and(digest, NIB), and(shr(4, digest), NIB))
            let x2 := add(and(x1, LANE16), and(shr(8, x1), LANE16))
            let csum := sub(960, shr(240, mul(x2, ONES16)))

            // Message chains 0..63, then checksum chains 64..66. Each chain runs from its digit d to step 14,
            // four steps per loop turn and the remaining 0..3 after (adrs = pre | chain << 160 | step << 144).
            let dg := digest
            for { let i := 0 } lt(i, LEN) { i := add(i, 1) } {
                let d
                switch lt(i, LEN1)
                case 1 {
                    d := shr(252, dg)
                    dg := shl(4, dg)
                }
                default { d := and(shr(shl(2, sub(sub(LEN, 1), i)), csum), W1) }

                let x := calldataload(add(sig, shl(5, i)))
                let a := or(or(pre, shl(160, i)), shl(144, d))
                let n := sub(W1, d)
                for {} gt(n, 3) { n := sub(n, 4) } {
                    mstore(ma, a)
                    mstore(mx, x)
                    x := keccak256(m, 0x60)
                    a := add(a, STEP)
                    mstore(ma, a)
                    mstore(mx, x)
                    x := keccak256(m, 0x60)
                    a := add(a, STEP)
                    mstore(ma, a)
                    mstore(mx, x)
                    x := keccak256(m, 0x60)
                    a := add(a, STEP)
                    mstore(ma, a)
                    mstore(mx, x)
                    x := keccak256(m, 0x60)
                    a := add(a, STEP)
                }
                if n {
                    mstore(ma, a)
                    mstore(mx, x)
                    x := keccak256(m, 0x60)
                    if gt(n, 1) {
                        a := add(a, STEP)
                        mstore(ma, a)
                        mstore(mx, x)
                        x := keccak256(m, 0x60)
                        if gt(n, 2) {
                            a := add(a, STEP)
                            mstore(ma, a)
                            mstore(mx, x)
                            x := keccak256(m, 0x60)
                        }
                    }
                }
                mstore(add(m, add(0xa0, shl(5, i))), x) // pk_i
            }
            mstore(add(m, 0x80), or(T_LEAF, pre))
            leaf := keccak256(add(m, 0x60), LEAF_INPUT)
        }
    }

    /// @notice The root a leaf hashes to through its authentication path (path[h] = the sibling at height h).
    function rootFromPath(
        bytes32 leaf,
        uint256 leafIndex,
        bytes32[HEIGHT] calldata path,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch
    ) internal pure returns (bytes32 node) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, pubSeed)
            let pre := or(T_NODE, or(shl(240, kind), shl(208, epoch)))
            node := leaf
            for { let h := 0 } lt(h, 12) { h := add(h, 1) } {
                let sib := calldataload(add(path, shl(5, h)))
                let up := add(h, 1)
                mstore(add(m, 0x20), or(pre, or(shl(176, shr(up, leafIndex)), shl(160, up))))
                switch and(shr(h, leafIndex), 1)
                case 0 {
                    mstore(add(m, 0x40), node)
                    mstore(add(m, 0x60), sib)
                }
                default {
                    mstore(add(m, 0x40), sib)
                    mstore(add(m, 0x60), node)
                }
                node := keccak256(m, 0x80)
            }
        }
    }

    /// @notice True if `sig` signs `digest` with leaf `leafIndex` of the tree whose root is `root`.
    function verify(
        bytes32[LEN] calldata sig,
        bytes32 digest,
        uint256 leafIndex,
        bytes32[HEIGHT] calldata path,
        bytes32 root,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch
    ) internal pure returns (bool) {
        if (leafIndex >= LEAVES || kind > 0xff || epoch > 0xffffffff) return false;
        bytes32 leaf = leafFromSig(sig, digest, pubSeed, kind, epoch, leafIndex);
        return rootFromPath(leaf, leafIndex, path, pubSeed, kind, epoch) == root;
    }
}
