// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeafWotsValidator, PackedUserOperation} from "../../src/erc7579/LeafWotsValidator.sol";
import {LeafWots} from "../../src/wots/LeafWots.sol";

interface HalmosVm {
    function prank(address sender) external;
    function assume(bool condition) external;
}

/// @dev Symbolic property checks, run with `halmos --match-contract LeafWotsValidatorHalmos` (Halmos 0.3.x). Every
///      `check_` argument is symbolic: Halmos proves the assertion for all values, or prints a counterexample.
///      Properties that would need the full WOTS+ verification (1,000+ symbolic keccak steps with data-dependent loop
///      counts) are left to the concrete and fuzz tests; these cover the checks around it.
contract LeafWotsValidatorHalmos {
    HalmosVm internal constant vm = HalmosVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    LeafWotsValidator internal v;
    address internal constant A = address(0xA11CE);
    address internal constant B = address(0xB0B);

    function setUp() public {
        v = new LeafWotsValidator();
        vm.prank(A);
        v.onInstall(abi.encode(bytes32(uint256(1)), bytes32(uint256(2)), uint32(5)));
        vm.prank(B);
        v.onInstall(abi.encode(bytes32(uint256(3)), bytes32(uint256(4)), uint32(5)));
    }

    function _state(address who) internal view returns (bytes32 r, bytes32 s, uint32 e, uint256 n, bool i) {
        return v.signerOf(who);
    }

    /// A signature whose length is not exactly 2,560 bytes always fails and changes nothing.
    function check_wrongLengthFails(bytes calldata sig, bytes32 hash) public {
        vm.assume(sig.length != 2560);
        PackedUserOperation memory op;
        op.signature = sig;
        (,,, uint256 before,) = _state(A);
        vm.prank(A);
        assert(v.validateUserOp(op, hash) == 1);
        (,,, uint256 afterN,) = _state(A);
        assert(afterN == before);
    }

    /// A leaf index of 4,096 or more always fails, whatever the rest of the signature.
    function check_leafIndexOutOfRangeFails(uint256 leafIndex, bytes32 hash) public {
        vm.assume(leafIndex >= 4096);
        PackedUserOperation memory op;
        op.signature = abi.encodePacked(leafIndex, new bytes(2528));
        vm.prank(A);
        assert(v.validateUserOp(op, hash) == 1);
    }

    /// An account without the module installed never validates.
    function check_uninstalledAccountFails(address who, bytes32 hash, uint256 leafIndex) public {
        vm.assume(who != A && who != B);
        PackedUserOperation memory op;
        // the module stops at "not installed" before it reads the signature, so its content does not matter
        op.signature = abi.encodePacked(leafIndex);
        vm.prank(who);
        assert(v.validateUserOp(op, hash) == 1);
    }

    /// Whatever any caller does with `rotate`, `onInstall` or `onUninstall`, account B's signer is untouched unless
    /// the caller is B.
    function check_callersOnlyChangeTheirOwnSigner(address caller, uint8 which, bytes32 root, bytes32 seed, uint32 epoch)
        public
    {
        vm.assume(caller != B);
        (bytes32 r0, bytes32 s0, uint32 e0, uint256 n0, bool i0) = _state(B);
        vm.prank(caller);
        if (which % 3 == 0) {
            try v.rotate(root, seed, epoch) {} catch {}
        } else if (which % 3 == 1) {
            try v.onInstall(abi.encode(root, seed, epoch)) {} catch {}
        } else {
            try v.onUninstall("") {} catch {}
        }
        (bytes32 r1, bytes32 s1, uint32 e1, uint256 n1, bool i1) = _state(B);
        assert(r0 == r1 && s0 == s1 && e0 == e1 && n0 == n1 && i0 == i1);
    }

    /// `rotate` succeeds only with a larger epoch and non-zero root and seed, and then starts again at leaf 0.
    function check_rotateRules(bytes32 root, bytes32 seed, uint32 epoch) public {
        vm.prank(A);
        try v.rotate(root, seed, epoch) {
            (bytes32 r, bytes32 s, uint32 e, uint256 n, bool i) = _state(A);
            assert(epoch > 5 && root != 0 && seed != 0);
            assert(r == root && s == seed && e == epoch && n == 0 && i);
        } catch {
            assert(epoch <= 5 || root == 0 || seed == 0);
        }
    }

    /// The WOTS+ checksum: for every digest the 3 checksum digits encode sum(15 - digit) over the 64 message
    /// digits, and the top checksum digit is at most 3 (the sum is at most 960 < 1024).
    function check_checksumDigits(bytes32 digest) public pure {
        uint256[67] memory d = LeafWots.digits(digest);
        uint256 csum;
        for (uint256 i; i < 64; ++i) {
            assert(d[i] < 16);
            unchecked {
                csum += 15 - d[i];
            }
        }
        assert(d[64] * 256 + d[65] * 16 + d[66] == csum);
        assert(d[64] <= 3);
    }
}
