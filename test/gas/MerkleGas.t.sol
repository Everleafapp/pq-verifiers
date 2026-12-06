// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "../utils/Base.sol";
import {MerkleHarness} from "../merkle/MerkleAuthPath.t.sol";

/// @dev Gas of one height-12 tweaked root computation over calldata, into snapshots/merkle.json.
contract MerkleGasTest is Base {
    function test_gas_merkle() public {
        MerkleHarness h = new MerkleHarness();
        bytes32[] memory path = new bytes32[](12);
        for (uint256 i; i < 12; ++i) path[i] = keccak256(abi.encode(i));
        h.rootTweaked(keccak256("leaf"), 1234, path, keccak256("seed"), 0, 0);
        vm.snapshotGasLastCall("merkle", "rootTweakedCalldata-height-12");
        path = new bytes32[](32);
        for (uint256 i; i < 32; ++i) path[i] = keccak256(abi.encode(i));
        h.rootTweaked(keccak256("leaf"), 0x12345678, path, keccak256("seed"), 0, 0);
        vm.snapshotGasLastCall("merkle", "rootTweakedCalldata-height-32");
    }
}
