// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title DelegationRegistry
/// @notice On-chain commitment and revocation registry for DELEGATE-X delegation chains.
/// @dev Stores cryptographic commitments (hashes) and EVM actor authorizations only.
///      Never store private keys, biometric data, raw credentials, or PII on-chain.
///      Full Ed25519 / W3C VCDM 2.0 / UCAN signature verification occurs off-chain.
contract DelegationRegistry {
    uint8 public constant MAX_CHAIN_DEPTH = 8;
    uint64 public constant MAX_TTL_SECONDS = 86400;

    struct Record {
        bytes32 delegationId;
        address controller;
        address issuerAddress;
        address subjectAddress;
        bytes32 issuerCommitment;
        bytes32 subjectCommitment;
        bytes32 parentId;
        bytes32 capabilitiesHash;
        bytes32 credentialHash;
        uint64 issuedAt;
        uint64 expiresAt;
        uint8 depth;
        bool exists;
        bool revoked;
    }

    mapping(bytes32 => Record) private _records;

    event DelegationAnchored(
        bytes32 indexed delegationId,
        bytes32 indexed parentId,
        address indexed controller,
        address issuerAddress,
        address subjectAddress,
        bytes32 issuerCommitment,
        bytes32 subjectCommitment,
        bytes32 capabilitiesHash,
        bytes32 credentialHash,
        uint64 issuedAt,
        uint64 expiresAt,
        uint8 depth
    );

    event DelegationRevoked(
        bytes32 indexed delegationId, address indexed revoker, uint64 revokedAt
    );

    error EmptyDelegationId();
    error EmptyCommitment();
    error InvalidAddress();
    error SelfDelegationNotAllowed();
    error AlreadyAnchored(bytes32 delegationId);
    error UnknownDelegation(bytes32 delegationId);
    error ParentNotActive(bytes32 parentId);
    error IssuerCommitmentMismatch();
    error InvalidExpiry(uint64 expiresAt);
    error ChildOutlivesParent(uint64 childExpiresAt, uint64 parentExpiresAt);
    error MaxChainDepthExceeded(uint8 maxDepth);
    error UnauthorizedAnchor(address caller);
    error UnauthorizedRevoker(address caller);
    error AlreadyRevoked(bytes32 delegationId);

    /// @notice Anchor a root delegation commitment authorized by `controller`.
    function anchorRoot(
        bytes32 delegationId,
        address controller,
        address issuerAddress,
        address subjectAddress,
        bytes32 issuerCommitment,
        bytes32 subjectCommitment,
        bytes32 capabilitiesHash,
        bytes32 credentialHash,
        uint64 expiresAt
    ) external {
        if (delegationId == bytes32(0)) revert EmptyDelegationId();
        if (_records[delegationId].exists) revert AlreadyAnchored(delegationId);
        if (controller == address(0) || issuerAddress == address(0) || subjectAddress == address(0))
        {
            revert InvalidAddress();
        }
        if (msg.sender != controller) revert UnauthorizedAnchor(msg.sender);
        if (issuerAddress == subjectAddress || issuerCommitment == subjectCommitment) {
            revert SelfDelegationNotAllowed();
        }
        _validateCommitments(issuerCommitment, subjectCommitment, capabilitiesHash, credentialHash);

        uint64 nowTs = uint64(block.timestamp);
        if (expiresAt <= nowTs || expiresAt > nowTs + MAX_TTL_SECONDS) {
            revert InvalidExpiry(expiresAt);
        }

        _storeAndEmit(
            delegationId,
            controller,
            issuerAddress,
            subjectAddress,
            issuerCommitment,
            subjectCommitment,
            bytes32(0),
            capabilitiesHash,
            credentialHash,
            nowTs,
            expiresAt,
            1
        );
    }

    /// @notice Anchor a child delegation commitment under an active parent delegation.
    /// @dev Caller must be either the parent's `subjectAddress` or `controller`.
    ///      Capability subset attenuation is enforced off-chain; on-chain enforces
    ///      parent liveness, bounded depth, issuer-subject linkage, and expiry monotonicity.
    function anchorChild(
        bytes32 delegationId,
        bytes32 parentId,
        address subjectAddress,
        bytes32 issuerCommitment,
        bytes32 subjectCommitment,
        bytes32 capabilitiesHash,
        bytes32 credentialHash,
        uint64 expiresAt
    ) external {
        if (delegationId == bytes32(0)) revert EmptyDelegationId();
        if (parentId == bytes32(0)) revert UnknownDelegation(parentId);
        if (_records[delegationId].exists) revert AlreadyAnchored(delegationId);

        Record storage parent = _records[parentId];
        if (!parent.exists) revert UnknownDelegation(parentId);
        if (!_isChainActive(parentId)) revert ParentNotActive(parentId);
        if (parent.depth >= MAX_CHAIN_DEPTH) revert MaxChainDepthExceeded(MAX_CHAIN_DEPTH);

        if (msg.sender != parent.subjectAddress && msg.sender != parent.controller) {
            revert UnauthorizedAnchor(msg.sender);
        }
        if (subjectAddress == address(0)) revert InvalidAddress();
        if (subjectAddress == parent.subjectAddress || issuerCommitment == subjectCommitment) {
            revert SelfDelegationNotAllowed();
        }
        if (issuerCommitment != parent.subjectCommitment) {
            revert IssuerCommitmentMismatch();
        }
        _validateCommitments(issuerCommitment, subjectCommitment, capabilitiesHash, credentialHash);

        uint64 nowTs = uint64(block.timestamp);
        if (expiresAt <= nowTs || expiresAt > nowTs + MAX_TTL_SECONDS) {
            revert InvalidExpiry(expiresAt);
        }
        if (expiresAt > parent.expiresAt) {
            revert ChildOutlivesParent(expiresAt, parent.expiresAt);
        }

        _storeAndEmit(
            delegationId,
            parent.controller,
            parent.subjectAddress,
            subjectAddress,
            issuerCommitment,
            subjectCommitment,
            parentId,
            capabilitiesHash,
            credentialHash,
            nowTs,
            expiresAt,
            parent.depth + 1
        );
    }

    /// @notice Revoke an anchored delegation. Only its issuer or controller may revoke.
    /// @dev Descendants are invalidated in O(1) bounded ancestry checks via `isActive` / `verifyChain`.
    function revoke(bytes32 delegationId) external {
        Record storage r = _records[delegationId];
        if (!r.exists) revert UnknownDelegation(delegationId);
        if (msg.sender != r.issuerAddress && msg.sender != r.controller) {
            revert UnauthorizedRevoker(msg.sender);
        }
        if (r.revoked) revert AlreadyRevoked(delegationId);

        r.revoked = true;
        emit DelegationRevoked(delegationId, msg.sender, uint64(block.timestamp));
    }

    function exists(bytes32 delegationId) external view returns (bool) {
        return _records[delegationId].exists;
    }

    function isExpired(bytes32 delegationId) external view returns (bool) {
        Record storage r = _records[delegationId];
        if (!r.exists) return false;
        return block.timestamp >= r.expiresAt;
    }

    function isRevoked(bytes32 delegationId) external view returns (bool) {
        Record storage r = _records[delegationId];
        if (!r.exists) return false;
        return r.revoked;
    }

    /// @notice Returns true iff `delegationId` and all bounded ancestors exist,
    ///         are not revoked, and have not expired.
    function isActive(bytes32 delegationId) external view returns (bool) {
        return _isChainActive(delegationId);
    }

    /// @notice Verifies bounded ancestry chain integrity and returns `(valid, depth)`.
    function verifyChain(bytes32 delegationId) external view returns (bool valid, uint8 depth) {
        Record storage leaf = _records[delegationId];
        if (!leaf.exists) return (false, 0);
        if (!_isChainActive(delegationId)) return (false, leaf.depth);
        return (true, leaf.depth);
    }

    /// @notice Verifies that stored off-chain commitment hashes match supplied values.
    function verifyCommitments(
        bytes32 delegationId,
        bytes32 issuerCommitment,
        bytes32 subjectCommitment,
        bytes32 capabilitiesHash,
        bytes32 credentialHash
    ) external view returns (bool) {
        Record storage r = _records[delegationId];
        if (!r.exists) return false;
        return r.issuerCommitment == issuerCommitment && r.subjectCommitment == subjectCommitment
            && r.capabilitiesHash == capabilitiesHash && r.credentialHash == credentialHash;
    }

    function getRecord(bytes32 delegationId) external view returns (Record memory) {
        Record memory r = _records[delegationId];
        if (!r.exists) revert UnknownDelegation(delegationId);
        return r;
    }

    function _validateCommitments(
        bytes32 issuerCommitment,
        bytes32 subjectCommitment,
        bytes32 capabilitiesHash,
        bytes32 credentialHash
    ) private pure {
        if (
            issuerCommitment == bytes32(0) || subjectCommitment == bytes32(0)
                || capabilitiesHash == bytes32(0) || credentialHash == bytes32(0)
        ) {
            revert EmptyCommitment();
        }
    }

    function _storeAndEmit(
        bytes32 delegationId,
        address controller,
        address issuerAddress,
        address subjectAddress,
        bytes32 issuerCommitment,
        bytes32 subjectCommitment,
        bytes32 parentId,
        bytes32 capabilitiesHash,
        bytes32 credentialHash,
        uint64 issuedAt,
        uint64 expiresAt,
        uint8 depth
    ) private {
        _records[delegationId] = Record({
            delegationId: delegationId,
            controller: controller,
            issuerAddress: issuerAddress,
            subjectAddress: subjectAddress,
            issuerCommitment: issuerCommitment,
            subjectCommitment: subjectCommitment,
            parentId: parentId,
            capabilitiesHash: capabilitiesHash,
            credentialHash: credentialHash,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            depth: depth,
            exists: true,
            revoked: false
        });

        emit DelegationAnchored(
            delegationId,
            parentId,
            controller,
            issuerAddress,
            subjectAddress,
            issuerCommitment,
            subjectCommitment,
            capabilitiesHash,
            credentialHash,
            issuedAt,
            expiresAt,
            depth
        );
    }

    function _isChainActive(bytes32 delegationId) private view returns (bool) {
        bytes32 currentId = delegationId;
        uint64 childExpiresAt = type(uint64).max;
        bytes32 childIssuerCommitment = bytes32(0);
        address childIssuerAddress = address(0);
        address childController = address(0);

        for (uint8 i = 0; i < MAX_CHAIN_DEPTH; ++i) {
            Record storage current = _records[currentId];
            if (!current.exists || current.revoked || block.timestamp >= current.expiresAt) {
                return false;
            }
            if (i > 0) {
                if (
                    current.expiresAt < childExpiresAt
                        || current.subjectCommitment != childIssuerCommitment
                        || current.subjectAddress != childIssuerAddress
                        || current.controller != childController
                ) {
                    return false;
                }
            }
            childExpiresAt = current.expiresAt;
            childIssuerCommitment = current.issuerCommitment;
            childIssuerAddress = current.issuerAddress;
            childController = current.controller;
            if (current.parentId == bytes32(0)) {
                return true;
            }
            currentId = current.parentId;
        }
        return false;
    }
}
