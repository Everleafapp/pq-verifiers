// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeafWotsFast} from "../wots/LeafWotsFast.sol";

/// @dev ERC-4337 v0.7+ packed user operation (same layout as the EntryPoint's).
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @title LeafWotsValidator
/// @notice An ERC-7579 validator module (type 1) that checks user operations with Leaf WOTS+ one-time signatures
///         (keccak256, w = 16, 67 chains) under a height-12 Merkle tree of 4,096 one-time keys.
/// @dev One singleton serves every account; each account's signer lives in `_signers[account]`, so validation only
///      touches storage associated with the account (ERC-7562). The account is `msg.sender`, never `userOp.sender`:
///      nobody else can burn an account's leaves by calling this contract directly.
///
///      One-time keys: the module keeps the lowest leaf that may still sign (`nextLeaf`) and only accepts a
///      signature from a leaf at or above it, then moves `nextLeaf` past it. A leaf is never accepted twice, and
///      skipped leaves are given up. When the tree runs out the account must `rotate` to a new tree first, with a
///      user operation signed by one of the last leaves.
///
///      Signature (`userOp.signature`, exactly 2,560 bytes):
///        uint256 leafIndex | bytes32[67] WOTS+ chain values | bytes32[12] authentication path (leaf level first)
///      The signed digest is the `userOpHash` the account passes in (which commits to the chain id and the
///      EntryPoint). Keys use `kind` 0.
///
///      ERC-1271: always refused. A message signature would use up a leaf inside a view call, where the module
///      cannot record it, so a second message could reuse the same one-time key. Sign messages with another module.
contract LeafWotsValidator {
    uint256 internal constant MODULE_TYPE_VALIDATOR = 1;
    uint256 internal constant VALIDATION_SUCCESS = 0;
    uint256 internal constant VALIDATION_FAILED = 1;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    uint256 public constant KIND = 0;
    uint256 public constant LEAVES = 4096;
    uint256 public constant SIG_LENGTH = 32 + 67 * 32 + 12 * 32;

    struct Signer {
        bytes32 root;
        bytes32 pubSeed;
        uint32 epoch;
        uint16 nextLeaf; // 0 .. 4096 (4096: all used)
        bool installed;
    }

    mapping(address account => Signer) internal _signers;

    event SignerSet(address indexed account, bytes32 root, bytes32 pubSeed, uint32 epoch);
    event LeafUsed(address indexed account, uint32 epoch, uint256 leafIndex);
    event SignerRemoved(address indexed account);

    error AlreadyInstalled(address account);
    error NotInstalled(address account);
    error BadSigner();
    error EpochMustGrow();

    // ---------------------------------------------------------------------------------------------------------
    // ERC-7579 module
    // ---------------------------------------------------------------------------------------------------------

    /// @param data abi.encode(bytes32 root, bytes32 pubSeed, uint32 epoch)
    function onInstall(bytes calldata data) external {
        if (_signers[msg.sender].installed) revert AlreadyInstalled(msg.sender);
        (bytes32 root, bytes32 pubSeed, uint32 epoch) = abi.decode(data, (bytes32, bytes32, uint32));
        _set(msg.sender, root, pubSeed, epoch);
    }

    function onUninstall(bytes calldata) external {
        if (!_signers[msg.sender].installed) revert NotInstalled(msg.sender);
        delete _signers[msg.sender];
        emit SignerRemoved(msg.sender);
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    function isInitialized(address account) external view returns (bool) {
        return _signers[account].installed;
    }

    // ---------------------------------------------------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------------------------------------------------

    /// @notice Checks `userOp.signature` over `userOpHash` for the calling account and burns the leaf on success.
    ///         Never reverts on a bad signature: returns 1 (SIG_VALIDATION_FAILED).
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external returns (uint256) {
        Signer storage s = _signers[msg.sender];
        if (!s.installed) return VALIDATION_FAILED;
        bytes calldata sig = userOp.signature;
        if (sig.length != SIG_LENGTH) return VALIDATION_FAILED;
        uint256 leafIndex = uint256(bytes32(sig[0:32]));
        if (leafIndex < s.nextLeaf || leafIndex >= LEAVES) return VALIDATION_FAILED;

        bytes32[67] calldata chains;
        bytes32[12] calldata path;
        assembly ("memory-safe") {
            chains := add(sig.offset, 32)
            path := add(sig.offset, 2176) // 32 + 67 * 32
        }
        if (!LeafWotsFast.verify(chains, userOpHash, leafIndex, path, s.root, s.pubSeed, KIND, s.epoch)) {
            return VALIDATION_FAILED;
        }
        s.nextLeaf = uint16(leafIndex + 1);
        emit LeafUsed(msg.sender, s.epoch, leafIndex);
        return VALIDATION_SUCCESS;
    }

    /// @notice ERC-1271 through the account: always refused (see the contract notes).
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return ERC1271_INVALID;
    }

    // ---------------------------------------------------------------------------------------------------------
    // Signer management (called by the account, i.e. through a user operation this module validated)
    // ---------------------------------------------------------------------------------------------------------

    /// @notice Installs the next tree: a new root and public seed, with a larger epoch. Starts again at leaf 0.
    function rotate(bytes32 root, bytes32 pubSeed, uint32 epoch) external {
        Signer storage s = _signers[msg.sender];
        if (!s.installed) revert NotInstalled(msg.sender);
        if (epoch <= s.epoch) revert EpochMustGrow();
        _set(msg.sender, root, pubSeed, epoch);
    }

    /// @notice The signer of an account: root, public seed, epoch, and the lowest leaf that may still sign.
    function signerOf(address account)
        external
        view
        returns (bytes32 root, bytes32 pubSeed, uint32 epoch, uint256 nextLeaf, bool installed)
    {
        Signer storage s = _signers[account];
        return (s.root, s.pubSeed, s.epoch, s.nextLeaf, s.installed);
    }

    function _set(address account, bytes32 root, bytes32 pubSeed, uint32 epoch) private {
        if (root == bytes32(0) || pubSeed == bytes32(0)) revert BadSigner();
        _signers[account] = Signer({root: root, pubSeed: pubSeed, epoch: epoch, nextLeaf: 0, installed: true});
        emit SignerSet(account, root, pubSeed, epoch);
    }
}
