// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "../utils/Base.sol";
import {LeafSigner} from "../utils/LeafSigner.sol";
import {MerkleAuthPath} from "../../src/merkle/MerkleAuthPath.sol";
import {LeafWotsValidator, PackedUserOperation as Op} from "../../src/erc7579/LeafWotsValidator.sol";

import {AccountERC7579} from "@openzeppelin/contracts/account/extensions/draft-AccountERC7579.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";

/// @dev The cheatcodes these tests need beyond Base's.
interface Vm7579 {
    function prank(address sender) external;
    function record() external;
    function accesses(address target) external returns (bytes32[] memory reads, bytes32[] memory writes);
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata data) external;
}

/// @dev A real ERC-7579 account: OpenZeppelin Contracts 5.7.0 `AccountERC7579` (pinned in lib/), with the
///      validator installed at construction.
contract TestAccount is AccountERC7579 {
    constructor(address validator, bytes memory initData) {
        _installModule(1, validator, initData);
    }
}

contract LeafWotsValidatorTest is Base {
    Vm7579 internal constant cheats = Vm7579(address(uint160(uint256(keccak256("hevm cheat code")))));
    address internal constant EP = address(ERC4337Utils.ENTRYPOINT_V09);

    bytes32 internal constant SECRET = keccak256("test-only secret, public in this file");
    bytes32 internal constant SEED = keccak256("test-only public seed");
    uint32 internal constant EPOCH = 1;

    LeafWotsValidator internal v;
    TestAccount internal acc;
    bytes32 internal root;
    bytes32[12][4] internal paths; // leaves 0..3 of one tree

    function _secret(bytes32 secret, uint256 leaf) internal pure returns (bytes32) {
        return keccak256(abi.encode(secret, leaf));
    }

    /// @dev A tree whose leaves 0..3 are real one-time keys; every sibling above height 2 is a fixed stand-in.
    function _tree(bytes32 secret, bytes32 seed, uint32 epoch) internal pure returns (bytes32 r, bytes32[12][4] memory p) {
        bytes32[4] memory l;
        for (uint256 i; i < 4; ++i) l[i] = LeafSigner.leaf(_secret(secret, i), seed, 0, epoch, i);
        bytes32 n0 = MerkleAuthPath.nodeHash(seed, 0, epoch, 1, 0, l[0], l[1]);
        bytes32 n1 = MerkleAuthPath.nodeHash(seed, 0, epoch, 1, 1, l[2], l[3]);
        for (uint256 i; i < 4; ++i) {
            p[i][0] = l[i ^ 1];
            p[i][1] = i < 2 ? n1 : n0;
            for (uint256 h = 2; h < 12; ++h) p[i][h] = keccak256(abi.encode("stand-in", h));
        }
        bytes32[] memory dyn = new bytes32[](12);
        for (uint256 h; h < 12; ++h) dyn[h] = p[0][h];
        r = MerkleAuthPath.rootTweaked(l[0], 0, dyn, seed, 0, epoch);
        for (uint256 i = 1; i < 4; ++i) {
            for (uint256 h; h < 12; ++h) dyn[h] = p[i][h];
            require(MerkleAuthPath.rootTweaked(l[i], i, dyn, seed, 0, epoch) == r, "tree");
        }
    }

    function setUp() public {
        v = new LeafWotsValidator();
        (root, paths) = _tree(SECRET, SEED, EPOCH);
        acc = new TestAccount(address(v), abi.encode(root, SEED, EPOCH));
    }

    function _sig(bytes32 secret, bytes32 seed, uint32 epoch, bytes32[12] memory path, bytes32 digest, uint256 leaf)
        internal
        pure
        returns (bytes memory)
    {
        bytes32[67] memory s = LeafSigner.sign(_secret(secret, leaf), digest, seed, 0, epoch, leaf);
        return abi.encodePacked(leaf, s, path);
    }

    function _op(bytes memory signature, uint256 seq) internal view returns (PackedUserOperation memory op) {
        op.sender = address(acc);
        op.nonce = uint256(uint160(address(v))) << 96 | seq;
        op.signature = signature;
    }

    /// @dev What the EntryPoint does in the validation phase.
    function _validate(bytes memory signature, bytes32 hash) internal returns (uint256) {
        cheats.prank(EP);
        return acc.validateUserOp(_op(signature, 0), hash, 0);
    }

    function _next() internal view returns (uint256 nextLeaf) {
        (,,, nextLeaf,) = v.signerOf(address(acc));
    }

    // ---------------------------------------------------------------------------------------------------------

    function test_installedOnARealAccount() public view {
        assertTrue(acc.isModuleInstalled(1, address(v), ""), "installed");
        assertTrue(v.isInitialized(address(acc)), "initialized");
        assertTrue(v.isModuleType(1) && !v.isModuleType(2), "module type");
        (bytes32 r, bytes32 s, uint32 e, uint256 n, bool ok) = v.signerOf(address(acc));
        assertTrue(ok && r == root && s == SEED && e == EPOCH && n == 0, "signer");
    }

    function test_validSignatureBurnsItsLeaf() public {
        bytes32 h = keccak256("op 1");
        bytes memory s0 = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        assertEq(_validate(s0, h), 0, "leaf 0");
        assertEq(_next(), 1, "next after 0");
        assertEq(_validate(s0, h), 1, "replay of leaf 0");
        bytes32 h2 = keccak256("op 2");
        assertEq(_validate(_sig(SECRET, SEED, EPOCH, paths[1], h2, 1), h2), 0, "leaf 1");
        assertEq(_next(), 2, "next after 1");
    }

    function test_skippingLeavesGivesThemUp() public {
        bytes32 h = keccak256("op");
        assertEq(_validate(_sig(SECRET, SEED, EPOCH, paths[3], h, 3), h), 0, "leaf 3");
        assertEq(_next(), 4, "next");
        assertEq(_validate(_sig(SECRET, SEED, EPOCH, paths[2], h, 2), h), 1, "leaf 2 after 3");
    }

    function test_badSignaturesFailWithoutReverting() public {
        bytes32 h = keccak256("op");
        bytes memory s = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        assertEq(_validate(s, keccak256("other op")), 1, "other hash");
        bytes memory t = bytes.concat(s);
        t[100] = t[100] ^ 0x01;
        assertEq(_validate(t, h), 1, "flipped bit");
        assertEq(_validate(bytes.concat(s, bytes1(0)), h), 1, "too long");
        bytes memory shortSig = new bytes(2559);
        assertEq(_validate(shortSig, h), 1, "too short");
        assertEq(_validate(_sig(keccak256("other key"), SEED, EPOCH, paths[0], h, 0), h), 1, "other key");
        bytes memory far = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        assembly { mstore(add(far, 32), 4096) }
        assertEq(_validate(far, h), 1, "leaf index out of range");
        assertEq(_next(), 0, "nothing burned");
    }

    function test_nobodyElseCanBurnAnAccountsLeaves() public {
        bytes32 h = keccak256("op");
        bytes memory s = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        // a front-runner calls the module directly with the account's pending signature
        Op memory op;
        op.sender = address(acc);
        op.signature = s;
        assertEq(v.validateUserOp(op, h), 1, "stranger");
        assertEq(_next(), 0, "account's counter untouched");
        assertEq(_validate(s, h), 0, "account still validates");
    }

    function test_erc1271IsRefused() public view {
        bytes32 h = keccak256("message");
        bytes memory s = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        assertTrue(acc.isValidSignature(h, abi.encodePacked(address(v), s)) != bytes4(0x1626ba7e), "1271");
    }

    function test_rotateThroughTheAccount() public {
        (bytes32 root2, bytes32[12][4] memory p2) = _tree(keccak256("next secret"), keccak256("next seed"), EPOCH + 1);
        bytes memory call = abi.encodeCall(LeafWotsValidator.rotate, (root2, keccak256("next seed"), EPOCH + 1));
        cheats.prank(EP);
        // mode 0: single call, default exec type; execution data: target (20 bytes) | value (32) | calldata
        acc.execute(bytes32(0), abi.encodePacked(address(v), uint256(0), call));
        (bytes32 r,, uint32 e, uint256 n,) = v.signerOf(address(acc));
        assertTrue(r == root2 && e == EPOCH + 1 && n == 0, "rotated");
        bytes32 h = keccak256("op");
        assertEq(_validate(_sig(SECRET, SEED, EPOCH, paths[0], h, 0), h), 1, "old tree");
        assertEq(
            _validate(_sig(keccak256("next secret"), keccak256("next seed"), EPOCH + 1, p2[0], h, 0), h), 0, "new tree"
        );
        // the epoch must grow
        cheats.prank(address(acc));
        cheats.expectRevert(LeafWotsValidator.EpochMustGrow.selector);
        v.rotate(root, SEED, EPOCH);
    }

    function test_installTwiceAndUninstall() public {
        cheats.prank(address(acc));
        cheats.expectRevert(abi.encodeWithSelector(LeafWotsValidator.AlreadyInstalled.selector, address(acc)));
        v.onInstall(abi.encode(root, SEED, EPOCH));
        cheats.prank(address(acc));
        v.onUninstall("");
        assertFalse(v.isInitialized(address(acc)), "removed");
        bytes32 h = keccak256("op");
        Op memory op;
        op.signature = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        cheats.prank(address(acc));
        assertEq(v.validateUserOp(op, h), 1, "after uninstall");
    }

    function test_zeroRootRefused() public {
        cheats.prank(address(0xBEEF));
        cheats.expectRevert(LeafWotsValidator.BadSigner.selector);
        v.onInstall(abi.encode(bytes32(0), SEED, EPOCH));
    }

    // ---------------------------------------------------------------------------------------------------------
    // ERC-7562 (validation rules bundlers enforce): the parts a module controls
    // ---------------------------------------------------------------------------------------------------------

    /// @dev STO-021: during validation the module may only touch storage "associated with the sender": slots
    ///      keccak256(sender || x) + n with small n. The account's signer struct is at keccak256(account || 0) + 0..2.
    function test_erc7562_storageIsAssociatedWithTheAccount() public {
        bytes32 h = keccak256("op");
        bytes memory s = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        cheats.record();
        assertEq(_validate(s, h), 0, "valid");
        (bytes32[] memory reads, bytes32[] memory writes) = cheats.accesses(address(v));
        uint256 base = uint256(keccak256(abi.encode(address(acc), uint256(0))));
        assertTrue(reads.length > 0 && writes.length > 0, "touched storage");
        for (uint256 i; i < reads.length; ++i) {
            uint256 slot = uint256(reads[i]);
            assertTrue(slot >= base && slot <= base + 2, "read outside the account's slots");
        }
        for (uint256 i; i < writes.length; ++i) {
            uint256 slot = uint256(writes[i]);
            assertTrue(slot >= base && slot <= base + 2, "write outside the account's slots");
        }
    }

    /// @dev OP-011/OP-012/OP-013 (and the CREATE and SELFDESTRUCT rules): the module's runtime code contains none of
    ///      the opcodes banned in validation, and GAS only right before a call (it makes no calls at all).
    function test_erc7562_noBannedOpcodes() public view {
        bytes memory code = address(v).code;
        // strip the CBOR metadata: its length is in the last two bytes
        uint256 meta = uint256(uint8(code[code.length - 2])) << 8 | uint8(code[code.length - 1]);
        uint256 end = code.length - meta - 2;
        for (uint256 pc; pc < end; ++pc) {
            uint8 op = uint8(code[pc]);
            if (op >= 0x60 && op <= 0x7f) {
                pc += op - 0x5f; // skip PUSH data
                continue;
            }
            assertTrue(!_banned(op), string.concat("banned opcode 0x", _hex(op), " at ", str(pc)));
            if (op == 0x5a) {
                uint8 nxt = uint8(code[pc + 1]);
                assertTrue(nxt == 0xf1 || nxt == 0xf2 || nxt == 0xf4 || nxt == 0xfa, "GAS not followed by a call");
            }
        }
    }

    function _banned(uint8 op) internal pure returns (bool) {
        return op == 0x31 // BALANCE
            || op == 0x32 // ORIGIN
            || op == 0x3a // GASPRICE
            || (op >= 0x40 && op <= 0x45) // BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT
            || op == 0x47 // SELFBALANCE
            || op == 0x48 // BASEFEE
            || op == 0x49 // BLOBHASH
            || op == 0x4a // BLOBBASEFEE
            || op == 0xf0 // CREATE
            || op == 0xf5 // CREATE2
            || op == 0xff; // SELFDESTRUCT
    }

    function _hex(uint8 b) internal pure returns (string memory) {
        bytes memory h = "0123456789abcdef";
        return string(abi.encodePacked(h[b >> 4], h[b & 15]));
    }

    // ---------------------------------------------------------------------------------------------------------
    // Gas: one validation through the account, as the EntryPoint calls it (execution gas of the call frame).
    // ---------------------------------------------------------------------------------------------------------

    function test_gas_validateUserOp() public {
        bytes32 h = keccak256("gas op");
        bytes memory s = _sig(SECRET, SEED, EPOCH, paths[0], h, 0);
        PackedUserOperation memory op = _op(s, 0);
        cheats.prank(EP);
        acc.validateUserOp(op, h, 0);
        vm.snapshotGasLastCall("erc7579", "account.validateUserOp (LeafWotsValidator, first leaf)");
        bytes32 h2 = keccak256("gas op 2");
        op.signature = _sig(SECRET, SEED, EPOCH, paths[1], h2, 1);
        cheats.prank(EP);
        acc.validateUserOp(op, h2, 0);
        vm.snapshotGasLastCall("erc7579", "account.validateUserOp (LeafWotsValidator, next leaf)");
    }
}
