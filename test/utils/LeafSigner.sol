// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeafWots} from "../../src/wots/LeafWots.sol";

/// @dev A test-only Leaf WOTS+ signer: makes one-time keys from a fuzzed secret, signs, and builds a root from a
///      fuzzed authentication path. Never use it for real keys: everything here is visible on chain.
library LeafSigner {
    function sk(bytes32 secret, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode(secret, i));
    }

    function sign(bytes32 secret, bytes32 digest, bytes32 seed, uint256 kind, uint256 epoch, uint256 leaf)
        internal
        pure
        returns (bytes32[67] memory sig)
    {
        uint256[67] memory d = LeafWots.digits(digest);
        for (uint256 i; i < 67; ++i) sig[i] = LeafWots.chain(sk(secret, i), 0, d[i], seed, kind, epoch, leaf, i);
    }

    function leaf(bytes32 secret, bytes32 seed, uint256 kind, uint256 epoch, uint256 idx) internal pure returns (bytes32) {
        bytes32[67] memory pk;
        for (uint256 i; i < 67; ++i) pk[i] = LeafWots.chain(sk(secret, i), 0, 15, seed, kind, epoch, idx, i);
        return keccak256(abi.encodePacked(seed, LeafWots.adrs(1, kind, epoch, idx, 0, 0), pk));
    }
}
