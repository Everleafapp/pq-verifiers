// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {WotsVectors} from "../wots/LeafWotsVectors.t.sol";
import {LeafWotsFastHarness} from "../wots/LeafWotsFast.t.sol";
import {LeafWots} from "../../src/wots/LeafWots.sol";
import {LeafSigner} from "../utils/LeafSigner.sol";
import {MerkleAuthPath} from "../../src/merkle/MerkleAuthPath.sol";

contract LeafWotsHarness {
    function verify(
        bytes32[67] calldata sig,
        bytes32 digest,
        uint256 idx,
        bytes32[12] calldata path,
        bytes32 root,
        bytes32 seed,
        uint256 kind,
        uint256 epoch
    ) external pure returns (bool) {
        return LeafWots.verify(sig, digest, idx, path, root, seed, kind, epoch);
    }
}

/// @dev Gas of one external verify call per kit vector, written to snapshots/leaf-wots.json by
///      `forge test --match-contract Gas`. The figure is the call's execution gas, measured by Foundry: it excludes
///      the 21,000 transaction base and the calldata cost, which script/gas-table.mjs adds per chain.
contract WotsGasTest is WotsVectors {
    LeafWotsFastHarness private fast;
    LeafWotsHarness private ref;

    function setUp() public {
        fast = new LeafWotsFastHarness();
        ref = new LeafWotsHarness();
    }

    function test_gas_leafWots() public {
        string memory j = vm.readFile(KIT);
        for (uint256 n; n < KIT_CASES; ++n) {
            Case memory c = _kitCase(j, n);
            require(fast.verify(c.sig, c.digest, c.idx, c.path, c.root, c.seed, c.kind, c.epoch), "fast");
            vm.snapshotGasLastCall("leaf-wots", string.concat("fast-kit-", str(n)));
            require(ref.verify(c.sig, c.digest, c.idx, c.path, c.root, c.seed, c.kind, c.epoch), "ref");
            vm.snapshotGasLastCall("leaf-wots", string.concat("reference-kit-", str(n)));
        }
    }

    /// Typical cost: min, mean and max over 64 pseudo-random digests (a signed digest is a hash, so its digits are
    /// uniform). The kit vectors above include the extreme digests 0x00..00 (most chain steps) and 0xff..ff (fewest).
    uint256 private constant RUNS = 64;

    function test_gas_leafWotsRandom() public {
        uint256[2] memory sum;
        uint256[2] memory lo = [type(uint256).max, type(uint256).max];
        uint256[2] memory hi;
        bytes32[12] memory path;
        bytes32[] memory dyn = new bytes32[](12);
        for (uint256 i; i < 12; ++i) {
            path[i] = keccak256(abi.encode("path", i));
            dyn[i] = path[i];
        }
        for (uint256 r; r < RUNS; ++r) {
            bytes32 digest = keccak256(abi.encode("digest", r));
            bytes32 secret = keccak256(abi.encode("secret", r));
            uint256 idx = r * 61 % 4096;
            bytes32[67] memory sig = LeafSigner.sign(secret, digest, bytes32(r), 0, 0, idx);
            bytes32 root = MerkleAuthPath.rootTweaked(LeafSigner.leaf(secret, bytes32(r), 0, 0, idx), idx, dyn, bytes32(r), 0, 0);
            for (uint256 v; v < 2; ++v) {
                bool ok = v == 0
                    ? fast.verify(sig, digest, idx, path, root, bytes32(r), 0, 0)
                    : ref.verify(sig, digest, idx, path, root, bytes32(r), 0, 0);
                require(ok, "random signature rejected");
                uint256 g = vm.snapshotGasLastCall("leaf-wots-scratch", "last");
                sum[v] += g;
                if (g < lo[v]) lo[v] = g;
                if (g > hi[v]) hi[v] = g;
            }
        }
        string[2] memory name = ["fast", "reference"];
        for (uint256 v; v < 2; ++v) {
            vm.snapshotValue("leaf-wots", string.concat(name[v], "-random-min"), lo[v]);
            vm.snapshotValue("leaf-wots", string.concat(name[v], "-random-mean"), sum[v] / RUNS);
            vm.snapshotValue("leaf-wots", string.concat(name[v], "-random-max"), hi[v]);
        }
    }
}
