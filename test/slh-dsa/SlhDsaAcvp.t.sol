// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "../utils/Base.sol";
import {SlhDsaHarness} from "./SlhDsaHarness.sol";

/// @dev Runs every SLH-DSA-SHA2-128s and -128f sigVer case of NIST ACVP-Server v1.1.0.43 (test/vectors/slh-dsa):
///      external/pure, external/preHash (with PH(M) computed by script/acvp-slh-dsa.mjs) and internal.
contract SlhDsaAcvpTest is Base {
    SlhDsaHarness internal h;

    function setUp() public {
        h = new SlhDsaHarness();
    }

    struct Case {
        uint256 tcId;
        bool expect;
        bytes32 pk;
        bytes message;
        bytes ctx;
        bytes sig;
        string iface;
        string preHash;
    }

    function _case(string memory j, uint256 i) internal pure returns (Case memory c, string memory p) {
        p = string.concat(".tests[", vm.toString(i), "]");
        c.tcId = vm.parseJsonUint(j, string.concat(p, ".tcId"));
        c.expect = vm.parseJsonBool(j, string.concat(p, ".testPassed"));
        bytes memory pk = vm.parseJsonBytes(j, string.concat(p, ".pk"));
        require(pk.length == 32, "pk length");
        c.pk = bytes32(pk);
        c.message = vm.parseJsonBytes(j, string.concat(p, ".message"));
        c.ctx = vm.parseJsonBytes(j, string.concat(p, ".context"));
        c.sig = vm.parseJsonBytes(j, string.concat(p, ".signature"));
        c.iface = vm.parseJsonString(j, string.concat(p, ".interface"));
        c.preHash = vm.parseJsonString(j, string.concat(p, ".preHash"));
    }

    function _run(string memory j, bool fast, uint256 i) internal view returns (bool got, Case memory c) {
        string memory p;
        (c, p) = _case(j, i);
        if (_eq(c.iface, "internal")) {
            got = h.verifyInternal(fast, c.pk, c.message, c.sig);
        } else if (_eq(c.preHash, "pure")) {
            got = h.verify(fast, c.pk, c.message, c.ctx, c.sig);
        } else {
            bytes11 oid = bytes11(vm.parseJsonBytes(j, string.concat(p, ".oid")));
            got = h.verifyPreHashed(fast, c.pk, oid, vm.parseJsonBytes(j, string.concat(p, ".ph")), c.ctx, c.sig);
        }
    }

    function _all(string memory file, bool fast) internal view {
        string memory j = vm.readFile(file);
        uint256 n = vm.parseJsonUint(j, ".count");
        uint256 valid;
        for (uint256 i; i < n; ++i) {
            (bool got, Case memory c) = _run(j, fast, i);
            if (got != c.expect) revert(string.concat("ACVP tcId ", vm.toString(c.tcId), got ? " accepted" : " rejected"));
            if (got) ++valid;
        }
        assertEq(n, 42, "case count");
        assertEq(valid, 6, "valid count");
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function test_acvp_sha2_128s() public view {
        _all("./test/vectors/slh-dsa/sha2-128s.json", false);
    }

    function test_acvp_sha2_128f() public view {
        _all("./test/vectors/slh-dsa/sha2-128f.json", true);
    }
}
