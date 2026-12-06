// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "../utils/Base.sol";
import {SlhDsaHarness} from "./SlhDsaHarness.sol";

/// @dev Loads the OpenSSL vectors (test/vectors/slh-dsa/openssl-*.json).
abstract contract SlhDsaOpensslVectors is Base {
    SlhDsaHarness internal h;

    string internal constant S = "./test/vectors/slh-dsa/openssl-sha2-128s.json";
    string internal constant F = "./test/vectors/slh-dsa/openssl-sha2-128f.json";

    struct Sig {
        bytes32 pk;
        bytes message;
        bytes ctx;
        bytes sig;
    }

    function setUp() public virtual {
        h = new SlhDsaHarness();
    }

    function _load(string memory file, uint256 i) internal view returns (Sig memory s) {
        string memory j = vm.readFile(file);
        string memory p = string.concat(".tests[", vm.toString(i), "]");
        s.pk = bytes32(vm.parseJsonBytes(j, string.concat(p, ".pk")));
        s.message = vm.parseJsonBytes(j, string.concat(p, ".message"));
        s.ctx = vm.parseJsonBytes(j, string.concat(p, ".context"));
        s.sig = vm.parseJsonBytes(j, string.concat(p, ".signature"));
    }
}

/// @dev Signatures made by OpenSSL 3.5 (script/gen-slh-dsa.mjs): all verify, and every kind of change is refused.
contract SlhDsaOpensslTest is SlhDsaOpensslVectors {

    function _all(string memory file, bool fast) internal view {
        for (uint256 i; i < 8; ++i) {
            Sig memory s = _load(file, i);
            assertTrue(h.verify(fast, s.pk, s.message, s.ctx, s.sig), "openssl signature rejected");
            // The same check through the internal interface, with M' built by hand.
            bytes memory mPrime = abi.encodePacked(uint8(0), uint8(s.ctx.length), s.ctx, s.message);
            assertTrue(h.verifyInternal(fast, s.pk, mPrime, s.sig), "internal rejects");
            // Wrong context, message, key or set.
            assertFalse(h.verify(fast, s.pk, s.message, bytes("other"), s.sig), "other context");
            s.message[0] ^= 0x01;
            assertFalse(h.verify(fast, s.pk, s.message, s.ctx, s.sig), "other message");
            s.message[0] ^= 0x01;
            assertFalse(h.verify(fast, s.pk ^ bytes32(uint256(1)), s.message, s.ctx, s.sig), "other root");
            assertFalse(h.verify(fast, s.pk ^ bytes32(uint256(1) << 255), s.message, s.ctx, s.sig), "other seed");
            assertFalse(h.verify(!fast, s.pk, s.message, s.ctx, s.sig), "other parameter set");
        }
    }

    function test_openssl_sha2_128s() public view {
        _all(S, false);
    }

    function test_openssl_sha2_128f() public view {
        _all(F, true);
    }

    /// One flipped bit anywhere in the signature (R, FORS or hypertree part) is refused.
    function testFuzz_bitFlip128s(uint256 which, uint256 pos, uint8 bit) public view {
        Sig memory s = _load(S, which % 8);
        pos %= s.sig.length;
        s.sig[pos] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(h.verify(false, s.pk, s.message, s.ctx, s.sig), "flipped signature accepted");
    }

    function testFuzz_bitFlip128f(uint256 which, uint256 pos, uint8 bit) public view {
        Sig memory s = _load(F, which % 8);
        pos %= s.sig.length;
        s.sig[pos] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(h.verify(true, s.pk, s.message, s.ctx, s.sig), "flipped signature accepted");
    }

    /// Any other length is refused without reading the signature.
    function testFuzz_wrongLength(uint16 len) public view {
        vm.assume(len != 7856);
        Sig memory s = _load(S, 0);
        bytes memory sig = new bytes(len);
        for (uint256 i; i < len && i < s.sig.length; ++i) sig[i] = s.sig[i];
        assertFalse(h.verify(false, s.pk, s.message, s.ctx, sig), "wrong length accepted");
    }

    /// A context longer than 255 bytes cannot be encoded in M' and is refused.
    function test_longContextRefused() public view {
        Sig memory s = _load(S, 0);
        assertFalse(h.verify(false, s.pk, s.message, new bytes(256), s.sig), "256-byte context accepted");
    }
}
