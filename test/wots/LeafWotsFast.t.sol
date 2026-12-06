// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {WotsVectors} from "./LeafWotsVectors.t.sol";
import {LeafWots} from "../../src/wots/LeafWots.sol";
import {LeafWotsFast} from "../../src/wots/LeafWotsFast.sol";

/// @dev Exposes LeafWotsFast over real calldata, as a verifying contract calls it.
contract LeafWotsFastHarness {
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
        return LeafWotsFast.verify(sig, digest, idx, path, root, seed, kind, epoch);
    }

    function leafFromSig(bytes32[67] calldata sig, bytes32 digest, bytes32 seed, uint256 kind, uint256 epoch, uint256 idx)
        external
        pure
        returns (bytes32)
    {
        return LeafWotsFast.leafFromSig(sig, digest, seed, kind, epoch, idx);
    }

    function rootFromPath(bytes32 leaf, uint256 idx, bytes32[12] calldata path, bytes32 seed, uint256 kind, uint256 epoch)
        external
        pure
        returns (bytes32)
    {
        return LeafWotsFast.rootFromPath(leaf, idx, path, seed, kind, epoch);
    }

    function digits(bytes32 digest) external pure returns (uint256[67] memory) {
        return LeafWotsFast.digits(digest);
    }
}

contract LeafWotsFastVectorsTest is WotsVectors {
    LeafWotsFastHarness internal h;

    function setUp() public {
        h = new LeafWotsFastHarness();
    }

    function _verify(Case memory c) private view returns (bool) {
        return h.verify(c.sig, c.digest, c.idx, c.path, c.root, c.seed, c.kind, c.epoch);
    }

    function test_kitSignatures() public view {
        string memory j = vm.readFile(KIT);
        for (uint256 n; n < KIT_CASES; ++n) {
            Case memory c = _kitCase(j, n);
            assertTrue(_verify(c), "kit signature rejected");
            assertEq(h.leafFromSig(c.sig, c.digest, c.seed, c.kind, c.epoch, c.idx), c.leaf, "leaf");
            c.digest = ~c.digest;
            assertFalse(_verify(c), "other digest accepted");
            c.digest = ~c.digest;
            c.idx ^= 1;
            assertFalse(_verify(c), "wrong index accepted");
            c.idx ^= 1;
            c.kind ^= 1;
            assertFalse(_verify(c), "wrong kind accepted");
            c.kind ^= 1;
            c.epoch += 1;
            assertFalse(_verify(c), "wrong epoch accepted");
            c.epoch -= 1;
            c.sig[n % 67] = keccak256(abi.encode(c.sig[n % 67]));
            assertFalse(_verify(c), "tampered signature accepted");
        }
    }

    function test_referenceDigitsAndLeaves() public view {
        string memory j = vm.readFile(REF_WOTS);
        for (uint256 k; k < 5; ++k) _checkRef(j, string.concat(".cases[", str(k), "]"));
    }

    function _checkRef(string memory j, string memory p) private view {
        bytes32 digest = vm.parseJsonBytes32(j, string.concat(p, ".digest"));
        uint256[] memory want = vm.parseJsonUintArray(j, string.concat(p, ".digits"));
        uint256[67] memory got = h.digits(digest);
        for (uint256 i; i < 67; ++i) assertEq(got[i], want[i], "digit");
        bytes32[67] memory sig = _sig(j, string.concat(p, ".sig"));
        uint256 kind = vm.parseJsonUint(j, string.concat(p, ".kind"));
        uint256 epoch = vm.parseJsonUint(j, string.concat(p, ".epoch"));
        uint256 leafIdx = vm.parseJsonUint(j, string.concat(p, ".leaf"));
        bytes32 leaf = h.leafFromSig(sig, digest, vm.parseJsonBytes32(j, ".pubSeed"), kind, epoch, leafIdx);
        assertEq(leaf, vm.parseJsonBytes32(j, string.concat(p, ".leafHash")), "reference leaf");
    }

    function test_referenceSignedDigest() public view {
        string memory j = vm.readFile(REF_TREE);
        uint256 idx = vm.parseJsonUint(j, ".signed.leafIndex");
        assertTrue(
            h.verify(
                _sig(j, ".signed.sig"),
                vm.parseJsonBytes32(j, ".signed.digest"),
                idx,
                _path(j, string.concat(".paths.", str(idx))),
                vm.parseJsonBytes32(j, ".root"),
                vm.parseJsonBytes32(j, ".pubSeed"),
                0,
                0
            ),
            "reference signature rejected"
        );
    }

    /// Indices, kinds and epochs out of range are refused, not aliased.
    function test_outOfRangeRefused() public view {
        Case memory c = _kitCase(vm.readFile(KIT), 0);
        assertFalse(h.verify(c.sig, c.digest, 4096, c.path, c.root, c.seed, c.kind, c.epoch), "index 4096");
        assertFalse(h.verify(c.sig, c.digest, c.idx, c.path, c.root, c.seed, 256, c.epoch), "kind 256");
        assertFalse(h.verify(c.sig, c.digest, c.idx, c.path, c.root, c.seed, c.kind, 1 << 32), "epoch 2^32");
    }
}
