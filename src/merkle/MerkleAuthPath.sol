// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MerkleAuthPath
/// @notice Recomputes the root of a binary hash tree from one leaf and its authentication path, as XMSS-style
///         signature schemes do: the path holds one sibling per level, bottom first, and bit h of the leaf index says
///         whether the running node is the left (0) or the right (1) child at height h.
/// @dev Two node hashes are offered.
///
///      Tweaked (the Leaf scheme, see docs/merkle.md): every node hash binds a public seed and an address word,
///        node(h, j) = keccak256(pubSeed || adrs || left || right)
///        adrs       = 2 << 248 | kind << 240 | epoch << 208 | j << 176 | h << 160      (j = node index at height h)
///      so a node of one tree, level or position cannot be reused at another (no multi-target shortcut).
///
///      Plain: node = keccak256(left || right). Only for trees whose leaves are already domain-separated and whose
///      users accept the weaker multi-target bound. It is not the hash used by any signature scheme in this repo.
///
///      Nothing here reverts on a wrong path: a wrong sibling yields a different root, and the caller compares.
///      Out-of-range arguments (height above MAX_HEIGHT, a leaf index with bits at or above the height, an epoch
///      or kind wider than its field) are caller errors and revert, because they would otherwise alias another
///      tree's address words.
library MerkleAuthPath {
    /// @notice The widest tree the address word can name: the node index field `j` is 32 bits.
    uint256 internal constant MAX_HEIGHT = 32;

    uint256 private constant T_NODE = 2 << 248;

    error HeightTooLarge();
    error IndexOutOfRange();
    error FieldTooWide();

    /// @notice The address word of node `j` at height `h` of tree (`kind`, `epoch`).
    function nodeAdrs(uint256 kind, uint256 epoch, uint256 h, uint256 j) internal pure returns (bytes32) {
        return bytes32(T_NODE | kind << 240 | epoch << 208 | j << 176 | h << 160);
    }

    /// @notice One tweaked node hash.
    function nodeHash(bytes32 pubSeed, uint256 kind, uint256 epoch, uint256 h, uint256 j, bytes32 left, bytes32 right)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(pubSeed, nodeAdrs(kind, epoch, h, j), left, right));
    }

    /// @notice The root of tree (`pubSeed`, `kind`, `epoch`) that `leaf` at `leafIndex` hashes to through `path`.
    ///         The tree height is `path.length`.
    function rootTweaked(
        bytes32 leaf,
        uint256 leafIndex,
        bytes32[] memory path,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch
    ) internal pure returns (bytes32 node) {
        uint256 height = path.length;
        _check(height, leafIndex, kind, epoch);
        node = leaf;
        for (uint256 h; h < height; ++h) {
            uint256 up = h + 1;
            uint256 j = leafIndex >> up;
            node = (leafIndex >> h) & 1 == 0
                ? nodeHash(pubSeed, kind, epoch, up, j, node, path[h])
                : nodeHash(pubSeed, kind, epoch, up, j, path[h], node);
        }
    }

    /// @notice `rootTweaked` over a calldata path, in assembly: the form a verifier contract calls.
    function rootTweakedCalldata(
        bytes32 leaf,
        uint256 leafIndex,
        bytes32[] calldata path,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch
    ) internal pure returns (bytes32 node) {
        uint256 height = path.length;
        _check(height, leafIndex, kind, epoch);
        assembly ("memory-safe") {
            // Scratch above the free memory pointer, never allocated: pubSeed | adrs | left | right.
            let m := mload(0x40)
            mstore(m, pubSeed)
            let pre := or(T_NODE, or(shl(240, kind), shl(208, epoch)))
            node := leaf
            let p := path.offset
            for { let h := 0 } lt(h, height) { h := add(h, 1) } {
                let sib := calldataload(add(p, shl(5, h)))
                let up := add(h, 1)
                mstore(add(m, 0x20), or(pre, or(shl(176, shr(up, leafIndex)), shl(160, up))))
                // Branch-free placement: the node goes left when bit h is 0, right when it is 1.
                let right := and(shr(h, leafIndex), 1)
                mstore(add(m, add(0x40, shl(5, right))), node)
                mstore(add(m, sub(0x60, shl(5, right))), sib)
                node := keccak256(m, 0x80)
            }
        }
    }

    /// @notice True if `leaf` at `leafIndex` is in the tweaked tree with root `root`. Never reverts on bad input
    ///         sizes either: they simply do not verify.
    function verifyTweaked(
        bytes32 root,
        bytes32 leaf,
        uint256 leafIndex,
        bytes32[] calldata path,
        bytes32 pubSeed,
        uint256 kind,
        uint256 epoch
    ) internal pure returns (bool) {
        if (path.length > MAX_HEIGHT || leafIndex >> path.length != 0 || kind > 0xff || epoch > 0xffffffff) {
            return false;
        }
        return rootTweakedCalldata(leaf, leafIndex, path, pubSeed, kind, epoch) == root;
    }

    /// @notice The root of a plain tree, node = keccak256(left || right), from a leaf and its path.
    function rootPlain(bytes32 leaf, uint256 leafIndex, bytes32[] memory path) internal pure returns (bytes32 node) {
        uint256 height = path.length;
        if (height > 256) revert HeightTooLarge();
        if (height < 256 && leafIndex >> height != 0) revert IndexOutOfRange();
        node = leaf;
        for (uint256 h; h < height; ++h) {
            node = (leafIndex >> h) & 1 == 0
                ? keccak256(abi.encodePacked(node, path[h]))
                : keccak256(abi.encodePacked(path[h], node));
        }
    }

    function _check(uint256 height, uint256 leafIndex, uint256 kind, uint256 epoch) private pure {
        if (height > MAX_HEIGHT) revert HeightTooLarge();
        if (leafIndex >> height != 0) revert IndexOutOfRange();
        if (kind > 0xff || epoch > 0xffffffff) revert FieldTooWide();
    }
}
