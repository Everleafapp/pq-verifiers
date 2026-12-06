// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SlhDsaSha2} from "../../src/slh-dsa/SlhDsaSha2.sol";

/// @dev Exposes SlhDsaSha2 over real calldata. `fast` picks SLH-DSA-SHA2-128f, otherwise 128s.
contract SlhDsaHarness {
    function _p(bool fast) private pure returns (SlhDsaSha2.Params memory) {
        return fast ? SlhDsaSha2.sha2_128f() : SlhDsaSha2.sha2_128s();
    }

    function verify(bool fast, bytes32 pk, bytes calldata message, bytes calldata ctx, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SlhDsaSha2.verify(_p(fast), pk, message, ctx, sig);
    }

    function verifyPreHashed(
        bool fast,
        bytes32 pk,
        bytes11 oid,
        bytes calldata ph,
        bytes calldata ctx,
        bytes calldata sig
    ) external view returns (bool) {
        return SlhDsaSha2.verifyPreHashed(_p(fast), pk, oid, ph, ctx, sig);
    }

    function verifyInternal(bool fast, bytes32 pk, bytes calldata mPrime, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SlhDsaSha2.verifyInternal(_p(fast), pk, mPrime, sig);
    }
}
