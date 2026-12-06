// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "../utils/Base.sol";
import {MerkleAuthPath} from "../../src/merkle/MerkleAuthPath.sol";

/// @dev Exposes the calldata variants over real calldata.
contract MerkleHarness {
    function rootTweaked(bytes32 leaf, uint256 idx, bytes32[] calldata path, bytes32 seed, uint256 kind, uint256 epoch)
        external
        pure
        returns (bytes32)
    {
        return MerkleAuthPath.rootTweakedCalldata(leaf, idx, path, seed, kind, epoch);
    }

    function verifyTweaked(
        bytes32 root,
        bytes32 leaf,
        uint256 idx,
        bytes32[] calldata path,
        bytes32 seed,
        uint256 kind,
        uint256 epoch
    ) external pure returns (bool) {
        return MerkleAuthPath.verifyTweaked(root, leaf, idx, path, seed, kind, epoch);
    }
}

contract MerkleAuthPathVectorsTest is Base {
    MerkleHarness private h;
    string private constant KIT = "./test/vectors/wots/kit-wots.json";
    string private constant LEAVES = "./test/vectors/wots/kit-leaves-0-0.txt";
    string private constant REF = "./test/vectors/wots/reference-tree.json";

    function setUp() public {
        h = new MerkleHarness();
    }

    /// Building main tree 0 from all 4,096 kit leaves gives the kit's root.
    function test_fullTreeFromKitLeaves() public {
        string memory j = vm.readFile(KIT);
        bytes32 seed = vm.parseJsonBytes32(j, ".pubSeed");
        bytes32[] memory level = new bytes32[](4096);
        for (uint256 i; i < 4096; ++i) level[i] = vm.parseBytes32(vm.readLine(LEAVES));
        vm.closeFile(LEAVES);
        for (uint256 hgt = 1; hgt <= 12; ++hgt) {
            bytes32[] memory up = new bytes32[](level.length / 2);
            for (uint256 k; k < up.length; ++k) {
                up[k] = MerkleAuthPath.nodeHash(seed, 0, 0, hgt, k, level[2 * k], level[2 * k + 1]);
            }
            level = up;
        }
        assertEq(level[0], vm.parseJsonBytes32(j, ".trees[0].root"), "root of tree 0");
    }

    struct Tree {
        bytes32 seed;
        uint256 kind;
        uint256 epoch;
        bytes32 root;
    }

    /// Every kit signature's leaf and auth path hash to its tree's root, through both variants.
    function test_kitAuthPaths() public view {
        string memory j = vm.readFile(KIT);
        for (uint256 t; t < 2; ++t) {
            string memory tp = string.concat(".trees[", str(t), "]");
            Tree memory tr = Tree({
                seed: vm.parseJsonBytes32(j, ".pubSeed"),
                kind: vm.parseJsonUint(j, string.concat(tp, ".kind")),
                epoch: vm.parseJsonUint(j, string.concat(tp, ".epoch")),
                root: vm.parseJsonBytes32(j, string.concat(tp, ".root"))
            });
            uint256 n = t == 0 ? 7 : 3;
            for (uint256 s; s < n; ++s) _checkPath(j, string.concat(tp, ".signatures[", str(s), "]"), tr);
        }
    }

    function _checkPath(string memory j, string memory sp, Tree memory tr) private view {
        bytes32 leaf = vm.parseJsonBytes32(j, string.concat(sp, ".leafHash"));
        uint256 idx = vm.parseJsonUint(j, string.concat(sp, ".leafIndex"));
        bytes32[] memory path = vm.parseJsonBytes32Array(j, string.concat(sp, ".authPath"));
        assertEq(path.length, 12, "path length");
        assertEq(MerkleAuthPath.rootTweaked(leaf, idx, path, tr.seed, tr.kind, tr.epoch), tr.root, "memory root");
        assertEq(h.rootTweaked(leaf, idx, path, tr.seed, tr.kind, tr.epoch), tr.root, "calldata root");
        assertTrue(h.verifyTweaked(tr.root, leaf, idx, path, tr.seed, tr.kind, tr.epoch), "verify");
        assertFalse(h.verifyTweaked(tr.root, leaf, idx ^ 1, path, tr.seed, tr.kind, tr.epoch), "wrong index");
        assertFalse(h.verifyTweaked(tr.root, leaf, idx, path, tr.seed, tr.kind ^ 1, tr.epoch), "wrong kind");
        assertFalse(h.verifyTweaked(tr.root, leaf, idx, path, tr.seed, tr.kind, tr.epoch + 1), "wrong epoch");
        assertFalse(h.verifyTweaked(tr.root, leaf, idx, path, ~tr.seed, tr.kind, tr.epoch), "wrong seed");
    }

    /// The reference tree's sample leaves and paths reach its root.
    function test_referenceTreePaths() public view {
        string memory j = vm.readFile(REF);
        bytes32 seed = vm.parseJsonBytes32(j, ".pubSeed");
        bytes32 root = vm.parseJsonBytes32(j, ".root");
        uint256[5] memory idxs = [uint256(0), 1, 1000, 4080, 4095];
        for (uint256 i; i < idxs.length; ++i) {
            string memory k = str(idxs[i]);
            bytes32 leaf = vm.parseJsonBytes32(j, string.concat(".leaves.", k));
            bytes32[] memory path = vm.parseJsonBytes32Array(j, string.concat(".paths.", k));
            assertEq(h.rootTweaked(leaf, idxs[i], path, seed, 0, 0), root, "reference path");
        }
    }
}

contract MerkleAuthPathFuzzTest is Base {
    MerkleHarness private h;

    function setUp() public {
        h = new MerkleHarness();
    }

    function _path(uint256 seed, uint256 height) private pure returns (bytes32[] memory p) {
        p = new bytes32[](height);
        for (uint256 i; i < height; ++i) p[i] = keccak256(abi.encode(seed, i));
    }

    /// The assembly calldata variant equals the plain Solidity one.
    function testFuzz_calldataEqualsMemory(bytes32 leaf, uint256 idx, uint256 ps, uint8 hgt, bytes32 seed, uint8 kind, uint32 epoch)
        public
        view
    {
        uint256 height = bound(hgt, 0, 32);
        idx = height == 0 ? 0 : idx % (1 << height);
        bytes32[] memory path = _path(ps, height);
        assertEq(
            h.rootTweaked(leaf, idx, path, seed, kind, epoch),
            MerkleAuthPath.rootTweaked(leaf, idx, path, seed, kind, epoch),
            "variants differ"
        );
    }

    /// Changing any one sibling, the leaf or the index changes the root.
    function testFuzz_anyChangeChangesRoot(bytes32 leaf, uint256 idx, uint256 ps, uint256 at, bytes32 flip) public view {
        vm.assume(flip != bytes32(0));
        bytes32[] memory path = _path(ps, 12);
        idx %= 4096;
        bytes32 root = h.rootTweaked(leaf, idx, path, bytes32(ps), 0, 0);
        at %= 12;
        bytes32[] memory bad = _path(ps, 12);
        bad[at] ^= flip;
        assertFalse(h.verifyTweaked(root, leaf, idx, bad, bytes32(ps), 0, 0), "flipped sibling verifies");
        assertFalse(h.verifyTweaked(root, leaf ^ flip, idx, path, bytes32(ps), 0, 0), "flipped leaf verifies");
        assertFalse(h.verifyTweaked(root, leaf, idx ^ (1 << at), path, bytes32(ps), 0, 0), "other index verifies");
    }

    /// Out-of-range arguments do not verify (and do not revert) in verifyTweaked.
    function testFuzz_outOfRangeRejected(bytes32 leaf, uint256 idx, uint256 epoch, uint256 kind) public view {
        bytes32[] memory path = _path(1, 12);
        idx = bound(idx, 4096, type(uint256).max);
        assertFalse(h.verifyTweaked(bytes32(0), leaf, idx, path, 0, 0, 0), "index above height");
        epoch = bound(epoch, 1 << 32, type(uint256).max);
        assertFalse(h.verifyTweaked(bytes32(0), leaf, 0, path, 0, 0, epoch), "epoch too wide");
        kind = bound(kind, 256, type(uint256).max);
        assertFalse(h.verifyTweaked(bytes32(0), leaf, 0, path, 0, kind, 0), "kind too wide");
    }

    /// Plain trees: a two-level example by hand.
    function test_plainRootByHand() public pure {
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        bytes32 c = keccak256("c");
        bytes32[] memory path = new bytes32[](2);
        path[0] = a;
        path[1] = c;
        bytes32 want = keccak256(abi.encodePacked(keccak256(abi.encodePacked(a, b)), c));
        assertEq(MerkleAuthPath.rootPlain(b, 1, path), want, "plain root");
    }
}
