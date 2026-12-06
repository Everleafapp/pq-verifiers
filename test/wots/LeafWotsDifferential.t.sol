// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "../utils/Base.sol";
import {LeafSigner} from "../utils/LeafSigner.sol";
import {LeafWots} from "../../src/wots/LeafWots.sol";
import {MerkleAuthPath} from "../../src/merkle/MerkleAuthPath.sol";
import {LeafWotsFastHarness} from "./LeafWotsFast.t.sol";

/// @dev LeafWotsFast (assembly) against LeafWots (reference) on fuzzed inputs, valid and invalid.
contract LeafWotsDifferentialTest is Base {
    LeafWotsFastHarness private h;

    function setUp() public {
        h = new LeafWotsFastHarness();
    }

    function _fill67(uint256 s) private pure returns (bytes32[67] memory a) {
        for (uint256 i; i < 67; ++i) a[i] = keccak256(abi.encode(s, "sig", i));
    }

    function _fill12(uint256 s) private pure returns (bytes32[12] memory a) {
        for (uint256 i; i < 12; ++i) a[i] = keccak256(abi.encode(s, "path", i));
    }

    function _dyn(bytes32[12] memory p) private pure returns (bytes32[] memory d) {
        d = new bytes32[](12);
        for (uint256 i; i < 12; ++i) d[i] = p[i];
    }

    /// Digits agree for every digest.
    function testFuzz_digits(bytes32 digest) public view {
        uint256[67] memory a = LeafWots.digits(digest);
        uint256[67] memory b = h.digits(digest);
        for (uint256 i; i < 67; ++i) assertEq(a[i], b[i], "digit");
    }

    /// Random (invalid) signatures recover the same leaf and root in both libraries.
    function testFuzz_sameLeafAndRoot(uint256 s, bytes32 digest, bytes32 seed, uint8 kind, uint32 epoch, uint256 idx)
        public
        view
    {
        idx %= 4096;
        bytes32[67] memory sig = _fill67(s);
        bytes32[12] memory path = _fill12(s);
        bytes32 leaf = LeafWots.leafFromSig(sig, digest, seed, kind, epoch, idx);
        assertEq(h.leafFromSig(sig, digest, seed, kind, epoch, idx), leaf, "leaf");
        assertEq(
            h.rootFromPath(leaf, idx, path, seed, kind, epoch),
            MerkleAuthPath.rootTweaked(leaf, idx, _dyn(path), seed, kind, epoch),
            "root"
        );
    }

    struct K {
        bytes32 seed;
        uint256 kind;
        uint256 epoch;
        uint256 idx;
        bytes32 root;
    }

    /// A fresh key signs a fuzzed digest; both libraries accept it, and both reject any one-word change.
    function testFuzz_signVerify(bytes32 secret, bytes32 digest, bytes32 seed, uint8 kind, uint32 epoch, uint256 idx, uint256 ps, uint256 at)
        public
        view
    {
        K memory k = K(seed, kind, epoch, idx % 4096, 0);
        bytes32[67] memory sig = LeafSigner.sign(secret, digest, k.seed, k.kind, k.epoch, k.idx);
        bytes32[12] memory path = _fill12(ps);
        bytes32 leaf = LeafSigner.leaf(secret, k.seed, k.kind, k.epoch, k.idx);
        k.root = MerkleAuthPath.rootTweaked(leaf, k.idx, _dyn(path), k.seed, k.kind, k.epoch);
        assertTrue(_both(sig, digest, path, k) == 2, "valid signature rejected");
        sig[at % 67] ^= bytes32(uint256(1));
        assertTrue(_both(sig, digest, path, k) == 0, "tampered signature accepted");
    }

    /// How many of the two libraries accept.
    function _both(bytes32[67] memory sig, bytes32 digest, bytes32[12] memory path, K memory k)
        private
        view
        returns (uint256 n)
    {
        if (LeafWots.verify(sig, digest, k.idx, path, k.root, k.seed, k.kind, k.epoch)) ++n;
        if (h.verify(sig, digest, k.idx, path, k.root, k.seed, k.kind, k.epoch)) ++n;
    }

    /// Signing a different digest with the same leaf: the old signature does not verify the new digest.
    function testFuzz_otherDigestRejected(bytes32 secret, bytes32 d1, bytes32 d2, uint256 idx) public view {
        vm.assume(d1 != d2);
        idx %= 4096;
        bytes32[67] memory sig = LeafSigner.sign(secret, d1, bytes32(0), 0, 0, idx);
        bytes32[12] memory path = _fill12(1);
        bytes32 root = MerkleAuthPath.rootTweaked(LeafSigner.leaf(secret, 0, 0, 0, idx), idx, _dyn(path), 0, 0, 0);
        assertFalse(h.verify(sig, d2, idx, path, root, 0, 0, 0), "other digest accepted");
    }
}
