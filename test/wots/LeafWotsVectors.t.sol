// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "../utils/Base.sol";
import {LeafWots} from "../../src/wots/LeafWots.sol";

/// @dev Reads the Quantum Kit vectors (test/vectors/wots) into fixed-size arrays.
abstract contract WotsVectors is Base {
    string internal constant KIT = "./test/vectors/wots/kit-wots.json";
    string internal constant REF_WOTS = "./test/vectors/wots/reference-wots.json";
    string internal constant REF_TREE = "./test/vectors/wots/reference-tree.json";

    struct Case {
        bytes32[67] sig;
        bytes32 digest;
        uint256 idx;
        bytes32[12] path;
        bytes32 root;
        bytes32 seed;
        uint256 kind;
        uint256 epoch;
        bytes32 leaf;
    }

    function _sig(string memory j, string memory key) internal pure returns (bytes32[67] memory s) {
        bytes32[] memory a = vm.parseJsonBytes32Array(j, key);
        require(a.length == 67, "sig length");
        for (uint256 i; i < 67; ++i) s[i] = a[i];
    }

    function _path(string memory j, string memory key) internal pure returns (bytes32[12] memory p) {
        bytes32[] memory a = vm.parseJsonBytes32Array(j, key);
        require(a.length == 12, "path length");
        for (uint256 i; i < 12; ++i) p[i] = a[i];
    }

    /// @dev The 10 kit signatures: 7 on main tree 0, then 3 on guardian tree 1.
    function _kitCase(string memory j, uint256 n) internal pure returns (Case memory c) {
        uint256 t = n < 7 ? 0 : 1;
        uint256 s = n < 7 ? n : n - 7;
        string memory tp = string.concat(".trees[", vm.toString(t), "]");
        string memory sp = string.concat(tp, ".signatures[", vm.toString(s), "]");
        c.sig = _sig(j, string.concat(sp, ".sig"));
        c.path = _path(j, string.concat(sp, ".authPath"));
        c.digest = vm.parseJsonBytes32(j, string.concat(sp, ".digest"));
        c.idx = vm.parseJsonUint(j, string.concat(sp, ".leafIndex"));
        c.leaf = vm.parseJsonBytes32(j, string.concat(sp, ".leafHash"));
        c.root = vm.parseJsonBytes32(j, string.concat(tp, ".root"));
        c.seed = vm.parseJsonBytes32(j, ".pubSeed");
        c.kind = vm.parseJsonUint(j, string.concat(tp, ".kind"));
        c.epoch = vm.parseJsonUint(j, string.concat(tp, ".epoch"));
    }

    uint256 internal constant KIT_CASES = 10;
}

contract LeafWotsVectorsTest is WotsVectors {
    function _verify(Case memory c) private pure returns (bool) {
        return LeafWots.verify(c.sig, c.digest, c.idx, c.path, c.root, c.seed, c.kind, c.epoch);
    }

    /// Every kit signature verifies and recovers the kit's leaf; changed inputs do not verify.
    function test_kitSignatures() public view {
        string memory j = vm.readFile(KIT);
        for (uint256 n; n < KIT_CASES; ++n) {
            Case memory c = _kitCase(j, n);
            assertTrue(_verify(c), "kit signature rejected");
            assertEq(LeafWots.leafFromSig(c.sig, c.digest, c.seed, c.kind, c.epoch, c.idx), c.leaf, "leaf");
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

    /// The digits equal the reference model's, and each reference signature recovers its leaf.
    function test_referenceDigitsAndLeaves() public view {
        string memory j = vm.readFile(REF_WOTS);
        bytes32 seed = vm.parseJsonBytes32(j, ".pubSeed");
        for (uint256 k; k < 5; ++k) {
            string memory p = string.concat(".cases[", str(k), "]");
            bytes32 digest = vm.parseJsonBytes32(j, string.concat(p, ".digest"));
            uint256[] memory want = vm.parseJsonUintArray(j, string.concat(p, ".digits"));
            uint256[67] memory got = LeafWots.digits(digest);
            for (uint256 i; i < 67; ++i) assertEq(got[i], want[i], "digit");
            bytes32 leaf = LeafWots.leafFromSig(
                _sig(j, string.concat(p, ".sig")),
                digest,
                seed,
                vm.parseJsonUint(j, string.concat(p, ".kind")),
                vm.parseJsonUint(j, string.concat(p, ".epoch")),
                vm.parseJsonUint(j, string.concat(p, ".leaf"))
            );
            assertEq(leaf, vm.parseJsonBytes32(j, string.concat(p, ".leafHash")), "reference leaf");
        }
    }

    /// The reference tree's signed digest verifies against its root.
    function test_referenceSignedDigest() public view {
        string memory j = vm.readFile(REF_TREE);
        uint256 idx = vm.parseJsonUint(j, ".signed.leafIndex");
        assertTrue(
            LeafWots.verify(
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
}
