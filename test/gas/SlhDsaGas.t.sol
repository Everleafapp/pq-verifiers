// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SlhDsaOpensslVectors} from "../slh-dsa/SlhDsaOpenssl.t.sol";

/// @dev Gas of one external `verify` call (pure SLH-DSA, 32-byte message) per OpenSSL vector, written to
///      snapshots/slh-dsa.json with min, mean and max per set. Execution gas only: the 21,000 base and calldata are
///      added per chain by script/gas-table.mjs.
contract SlhDsaGasTest is SlhDsaOpensslVectors {
    function _measure(string memory file, bool fast, string memory name) internal {
        uint256 sum;
        uint256 lo = type(uint256).max;
        uint256 hi;
        for (uint256 i; i < 8; ++i) {
            Sig memory s = _load(file, i);
            require(h.verify(fast, s.pk, s.message, s.ctx, s.sig), "rejected");
            uint256 g = vm.snapshotGasLastCall("slh-dsa-scratch", "last");
            sum += g;
            if (g < lo) lo = g;
            if (g > hi) hi = g;
        }
        vm.snapshotValue("slh-dsa", string.concat(name, "-min"), lo);
        vm.snapshotValue("slh-dsa", string.concat(name, "-mean"), sum / 8);
        vm.snapshotValue("slh-dsa", string.concat(name, "-max"), hi);
    }

    function test_gas_slhDsa() public {
        _measure(S, false, "sha2-128s");
        _measure(F, true, "sha2-128f");
    }
}
