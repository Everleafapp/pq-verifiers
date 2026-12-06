// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleAuthPath} from "../merkle/MerkleAuthPath.sol";

/// @title LeafWots
/// @notice WOTS+ one-time signatures over keccak256 under a height-12 Merkle tree: the Leaf scheme. This is the
///         readable reference, written in plain Solidity so each step can be checked against docs/wots-leaf.md.
///         Contracts should call LeafWotsFast, which computes exactly the same values for far less gas (the test
///         suite checks the two against each other on vectors and fuzzed inputs).
/// @dev Parameters: n = 32 bytes, w = 16. A 32-byte digest is signed as 64 base-16 digits plus 3 checksum digits:
///      67 hash chains of 15 steps. Every hash is tweaked: H(pubSeed, adrs, data) = keccak256(pubSeed || adrs || data)
///      with adrs = type << 248 | kind << 240 | epoch << 208 | a << 176 | b << 160 | c << 144:
///        type 0, chain step: a = leaf, b = chain (0..66), c = step (0..14)
///        type 1, leaf (the 67 chain ends compressed): a = leaf
///        type 2, tree node: a = node index at its height, b = height (1..12)
///      A wrong signature never reverts: it recovers a different leaf and root, and `verify` returns false.
library LeafWots {
    uint256 internal constant N = 32;
    uint256 internal constant LOG_W = 4;
    uint256 internal constant W = 16;
    uint256 internal constant LEN1 = 64;
    uint256 internal constant LEN2 = 3;
    uint256 internal constant LEN = 67;
    uint256 internal constant HEIGHT = 12;
    uint256 internal constant LEAVES = 4096;

    uint256 internal constant T_CHAIN = 0;
    uint256 internal constant T_LEAF = 1;

    /// @notice The address word of a hash call.
    function adrs(uint256 typ, uint256 kind, uint256 epoch, uint256 a, uint256 b, uint256 c)
        internal
        pure
        returns (bytes32)
    {
        return bytes32(typ << 248 | kind << 240 | epoch << 208 | a << 176 | b << 160 | c << 144);
    }

    /// @notice The base-16 digits a digest is signed as: 64 message nibbles (high nibble first), then the 3 digits
    ///         (most significant first) of the checksum sum(15 - digit).
    function digits(bytes32 digest) internal pure returns (uint256[LEN] memory d) {
        uint256 csum;
        for (uint256 i; i < LEN1; ++i) {
            d[i] = (uint256(digest) >> (256 - LOG_W * (i + 1))) & (W - 1);
            csum += W - 1 - d[i];
        }
        for (uint256 j; j < LEN2; ++j) {
            d[LEN1 + j] = (csum >> (LOG_W * (LEN2 - 1 - j))) & (W - 1);
        }
    }

    /// @notice Applies chain steps `from` .. `to - 1` of chain `i` of leaf `leaf` to `x`.
    function chain(bytes32 x, uint256 from, uint256 to, bytes32 pubSeed, uint256 kind, uint256 epoch, uint256 leaf, uint256 i)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 s = from; s < to; ++s) {
            x = keccak256(abi.encodePacked(pubSeed, adrs(T_CHAIN, kind, epoch, leaf, i, s), x));
        }
        return x;
    }

    /// @notice The leaf a signature recovers for `digest`. It equals the signer's leaf only if the signature is valid.
    function leafFromSig(
        bytes32[LEN] memory sig,
        bytes32 digest,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch,
        uint256 leafIndex
    ) internal pure returns (bytes32) {
        uint256[LEN] memory d = digits(digest);
        bytes32[LEN] memory pk;
        for (uint256 i; i < LEN; ++i) {
            pk[i] = chain(sig[i], d[i], W - 1, pubSeed, kind, epoch, leafIndex, i);
        }
        return keccak256(abi.encodePacked(pubSeed, adrs(T_LEAF, kind, epoch, leafIndex, 0, 0), pk));
    }

    /// @notice True if `sig` signs `digest` with leaf `leafIndex` of the tree (`pubSeed`, `kind`, `epoch`) whose
    ///         root is `root`. Out-of-range indices, kinds and epochs return false.
    function verify(
        bytes32[LEN] memory sig,
        bytes32 digest,
        uint256 leafIndex,
        bytes32[HEIGHT] memory path,
        bytes32 root,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch
    ) internal pure returns (bool) {
        if (leafIndex >= LEAVES || kind > 0xff || epoch > 0xffffffff) return false;
        bytes32 leaf = leafFromSig(sig, digest, pubSeed, kind, epoch, leafIndex);
        bytes32[] memory p = new bytes32[](HEIGHT);
        for (uint256 h; h < HEIGHT; ++h) p[h] = path[h];
        return MerkleAuthPath.rootTweaked(leaf, leafIndex, p, pubSeed, kind, epoch) == root;
    }
}
