// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DelegationRegistry} from "../src/DelegationRegistry.sol";

contract DelegationRegistryTest is Test {
    DelegationRegistry internal registry;

    address internal controller = address(0xC017);
    address internal rootAgent = address(0xA001);
    address internal childAgent = address(0xA002);
    address internal grandchildAgent = address(0xA003);
    address internal siblingAgent = address(0xA004);
    address internal attacker = address(0xBAD1);

    bytes32 internal rootId = keccak256("delegation-root");
    bytes32 internal childId = keccak256("delegation-child");
    bytes32 internal grandchildId = keccak256("delegation-grandchild");
    bytes32 internal siblingId = keccak256("delegation-sibling");

    bytes32 internal rootIssuerComm = keccak256("urn:delegate-x:agent:root");
    bytes32 internal childSubjectComm = keccak256("urn:delegate-x:agent:child");
    bytes32 internal grandchildSubjectComm = keccak256("urn:delegate-x:agent:grandchild");
    bytes32 internal siblingSubjectComm = keccak256("urn:delegate-x:agent:sibling");

    bytes32 internal capsHash = keccak256("supplier:read,delegation:delegate");
    bytes32 internal leafCapsHash = keccak256("supplier:read");
    bytes32 internal credHash = keccak256("vc-json-hash");

    function setUp() public {
        registry = new DelegationRegistry();
        vm.warp(1_700_000_000);
    }

    function _anchorRoot(uint64 ttl) internal returns (uint64 expiresAt) {
        expiresAt = uint64(block.timestamp) + ttl;
        vm.prank(controller);
        registry.anchorRoot(
            rootId,
            controller,
            rootAgent,
            childAgent,
            rootIssuerComm,
            childSubjectComm,
            capsHash,
            credHash,
            expiresAt
        );
    }

    function test_AnchorRoot() public {
        uint64 exp = _anchorRoot(3600);
        assertTrue(registry.exists(rootId));
        assertTrue(registry.isActive(rootId));
        assertFalse(registry.isRevoked(rootId));
        assertFalse(registry.isExpired(rootId));

        (bool valid, uint8 depth) = registry.verifyChain(rootId);
        assertTrue(valid);
        assertEq(depth, 1);

        assertTrue(
            registry.verifyCommitments(rootId, rootIssuerComm, childSubjectComm, capsHash, credHash)
        );
        assertEq(registry.getRecord(rootId).expiresAt, exp);
    }

    function test_AnchorChild() public {
        uint64 parentExp = _anchorRoot(3600);
        uint64 childExp = uint64(block.timestamp) + 1800;

        vm.prank(childAgent);
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            childExp
        );

        assertTrue(registry.isActive(childId));
        (bool valid, uint8 depth) = registry.verifyChain(childId);
        assertTrue(valid);
        assertEq(depth, 2);
        assertLt(registry.getRecord(childId).expiresAt, parentExp);
    }

    function test_RevertDuplicateId() public {
        uint64 exp = _anchorRoot(3600);
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(DelegationRegistry.AlreadyAnchored.selector, rootId));
        registry.anchorRoot(
            rootId,
            controller,
            rootAgent,
            childAgent,
            rootIssuerComm,
            childSubjectComm,
            capsHash,
            credHash,
            exp
        );
    }

    function test_RevertNonExistentParent() public {
        bytes32 missingParent = keccak256("missing");
        uint64 exp = uint64(block.timestamp) + 600;
        vm.prank(childAgent);
        vm.expectRevert(
            abi.encodeWithSelector(DelegationRegistry.UnknownDelegation.selector, missingParent)
        );
        registry.anchorChild(
            childId,
            missingParent,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
    }

    function test_RevertRevokedParent() public {
        _anchorRoot(3600);
        vm.prank(controller);
        registry.revoke(rootId);

        uint64 exp = uint64(block.timestamp) + 600;
        vm.prank(childAgent);
        vm.expectRevert(abi.encodeWithSelector(DelegationRegistry.ParentNotActive.selector, rootId));
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
    }

    function test_RevertExpiredParent() public {
        _anchorRoot(100);
        vm.warp(block.timestamp + 100);
        assertTrue(registry.isExpired(rootId));

        uint64 exp = uint64(block.timestamp) + 600;
        vm.prank(childAgent);
        vm.expectRevert(abi.encodeWithSelector(DelegationRegistry.ParentNotActive.selector, rootId));
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
    }

    function test_RevertChildOutlivesParent() public {
        uint64 parentExp = _anchorRoot(1000);
        uint64 tooLong = parentExp + 1;

        vm.prank(childAgent);
        vm.expectRevert(
            abi.encodeWithSelector(
                DelegationRegistry.ChildOutlivesParent.selector, tooLong, parentExp
            )
        );
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            tooLong
        );
    }

    function test_RevertUnauthorizedAnchor() public {
        uint64 exp = uint64(block.timestamp) + 3600;
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(DelegationRegistry.UnauthorizedAnchor.selector, attacker)
        );
        registry.anchorRoot(
            rootId,
            controller,
            rootAgent,
            childAgent,
            rootIssuerComm,
            childSubjectComm,
            capsHash,
            credHash,
            exp
        );

        _anchorRoot(3600);
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(DelegationRegistry.UnauthorizedAnchor.selector, attacker)
        );
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
    }

    function test_RevertUnauthorizedRevoke() public {
        _anchorRoot(3600);
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(DelegationRegistry.UnauthorizedRevoker.selector, attacker)
        );
        registry.revoke(rootId);
    }

    function test_RevertDuplicateRevoke() public {
        _anchorRoot(3600);
        vm.prank(rootAgent);
        registry.revoke(rootId);

        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(DelegationRegistry.AlreadyRevoked.selector, rootId));
        registry.revoke(rootId);
    }

    function test_ParentRevocationInvalidatesDescendants() public {
        uint64 exp = _anchorRoot(3600);
        vm.prank(childAgent);
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            capsHash,
            credHash,
            exp
        );
        vm.prank(grandchildAgent);
        registry.anchorChild(
            grandchildId,
            childId,
            siblingAgent,
            grandchildSubjectComm,
            siblingSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );

        assertTrue(registry.isActive(grandchildId));

        vm.prank(controller);
        registry.revoke(rootId);

        assertFalse(registry.isActive(rootId));
        assertFalse(registry.isActive(childId));
        assertFalse(registry.isActive(grandchildId));
        (bool valid,) = registry.verifyChain(grandchildId);
        assertFalse(valid);
    }

    function test_SiblingDelegationPreservedOnBranchRevocation() public {
        uint64 exp = _anchorRoot(3600);
        vm.prank(childAgent);
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
        vm.prank(childAgent);
        registry.anchorChild(
            siblingId,
            rootId,
            siblingAgent,
            childSubjectComm,
            siblingSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );

        vm.prank(childAgent);
        registry.revoke(childId);

        assertFalse(registry.isActive(childId));
        assertTrue(registry.isActive(siblingId));
    }

    function test_RevertInvalidCommitments() public {
        uint64 exp = uint64(block.timestamp) + 3600;
        vm.prank(controller);
        vm.expectRevert(DelegationRegistry.EmptyCommitment.selector);
        registry.anchorRoot(
            rootId,
            controller,
            rootAgent,
            childAgent,
            rootIssuerComm,
            childSubjectComm,
            bytes32(0),
            credHash,
            exp
        );

        _anchorRoot(3600);
        assertFalse(
            registry.verifyCommitments(
                rootId, rootIssuerComm, childSubjectComm, keccak256("wrong"), credHash
            )
        );
    }

    function test_MaxDelegationDepthEnforced() public {
        uint64 exp = _anchorRoot(3600);
        bytes32 prevId = rootId;
        address prevSubject = childAgent;
        bytes32 prevComm = childSubjectComm;

        for (uint8 d = 2; d <= registry.MAX_CHAIN_DEPTH(); ++d) {
            bytes32 nextId = keccak256(abi.encodePacked("del", d));
            address nextSubject = address(uint160(0xB000 + d));
            bytes32 nextComm = keccak256(abi.encodePacked("agent", d));

            vm.prank(prevSubject);
            registry.anchorChild(
                nextId, prevId, nextSubject, prevComm, nextComm, capsHash, credHash, exp
            );
            prevId = nextId;
            prevSubject = nextSubject;
            prevComm = nextComm;
        }

        // Depth 9 must revert
        bytes32 overflowId = keccak256("overflow");
        vm.prank(prevSubject);
        vm.expectRevert(
            abi.encodeWithSelector(
                DelegationRegistry.MaxChainDepthExceeded.selector, registry.MAX_CHAIN_DEPTH()
            )
        );
        registry.anchorChild(
            overflowId,
            prevId,
            address(0xB999),
            prevComm,
            keccak256("overflow-agent"),
            leafCapsHash,
            credHash,
            exp
        );
    }

    function test_GasBoundedAncestryCheck() public {
        uint64 exp = _anchorRoot(3600);
        bytes32 prevId = rootId;
        address prevSubject = childAgent;
        bytes32 prevComm = childSubjectComm;

        for (uint8 d = 2; d <= registry.MAX_CHAIN_DEPTH(); ++d) {
            bytes32 nextId = keccak256(abi.encodePacked("gas-del", d));
            address nextSubject = address(uint160(0xC000 + d));
            bytes32 nextComm = keccak256(abi.encodePacked("gas-agent", d));

            vm.prank(prevSubject);
            registry.anchorChild(
                nextId, prevId, nextSubject, prevComm, nextComm, capsHash, credHash, exp
            );
            prevId = nextId;
            prevSubject = nextSubject;
            prevComm = nextComm;
        }

        uint256 gasBefore = gasleft();
        bool active = registry.isActive(prevId);
        uint256 gasUsed = gasBefore - gasleft();
        assertTrue(active);
        // Bounded 8-hop check should stay well below 150,000 gas
        assertLt(gasUsed, 150_000);
    }

    function test_RevertChildIssuerCommitmentMismatch() public {
        uint64 exp = _anchorRoot(3600);
        bytes32 forgedIssuerComm = keccak256("urn:delegate-x:agent:forged");

        vm.prank(childAgent);
        vm.expectRevert(DelegationRegistry.IssuerCommitmentMismatch.selector);
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            forgedIssuerComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
    }

    function test_ChildInheritsParentIssuerAddressAndController() public {
        uint64 exp = _anchorRoot(3600);
        vm.prank(childAgent);
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );

        DelegationRegistry.Record memory childRec = registry.getRecord(childId);
        assertEq(childRec.issuerAddress, childAgent);
        assertEq(childRec.controller, controller);
        assertEq(childRec.issuerCommitment, childSubjectComm);
    }

    function test_RevertSelfDelegationInRootAndChild() public {
        uint64 exp = uint64(block.timestamp) + 3600;
        vm.prank(controller);
        vm.expectRevert(DelegationRegistry.SelfDelegationNotAllowed.selector);
        registry.anchorRoot(
            rootId,
            controller,
            rootAgent,
            rootAgent,
            rootIssuerComm,
            childSubjectComm,
            capsHash,
            credHash,
            exp
        );

        _anchorRoot(3600);
        vm.prank(childAgent);
        vm.expectRevert(DelegationRegistry.SelfDelegationNotAllowed.selector);
        registry.anchorChild(
            childId,
            rootId,
            childAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
    }

    function test_RevertForeignControllerCannotAnchorChild() public {
        uint64 exp = _anchorRoot(3600);
        address foreignController = address(0xF00D);
        vm.prank(foreignController);
        vm.expectRevert(
            abi.encodeWithSelector(
                DelegationRegistry.UnauthorizedAnchor.selector, foreignController
            )
        );
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            exp
        );
    }

    function testFuzz_AnchorRootAndCommitments(
        bytes32 fuzzId,
        bytes32 fuzzCaps,
        bytes32 fuzzCred,
        uint64 ttl
    ) public {
        vm.assume(fuzzId != bytes32(0) && fuzzCaps != bytes32(0) && fuzzCred != bytes32(0));
        uint64 boundedTtl = uint64(bound(ttl, 1, registry.MAX_TTL_SECONDS()));
        uint64 exp = uint64(block.timestamp) + boundedTtl;

        vm.prank(controller);
        registry.anchorRoot(
            fuzzId,
            controller,
            rootAgent,
            childAgent,
            rootIssuerComm,
            childSubjectComm,
            fuzzCaps,
            fuzzCred,
            exp
        );

        assertTrue(registry.isActive(fuzzId));
        assertTrue(
            registry.verifyCommitments(fuzzId, rootIssuerComm, childSubjectComm, fuzzCaps, fuzzCred)
        );
    }

    function testFuzz_ChildExpiryBoundedByParent(uint64 parentTtl, uint64 childTtl) public {
        uint64 pTtl = uint64(bound(parentTtl, 10, registry.MAX_TTL_SECONDS()));
        uint64 parentExp = _anchorRoot(pTtl);
        uint64 cTtl = uint64(bound(childTtl, 1, registry.MAX_TTL_SECONDS()));
        uint64 childExp = uint64(block.timestamp) + cTtl;

        vm.prank(childAgent);
        if (childExp > parentExp) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    DelegationRegistry.ChildOutlivesParent.selector, childExp, parentExp
                )
            );
        }
        registry.anchorChild(
            childId,
            rootId,
            grandchildAgent,
            childSubjectComm,
            grandchildSubjectComm,
            leafCapsHash,
            credHash,
            childExp
        );
    }
}

contract RegistryHandler is Test {
    DelegationRegistry public registry;
    bytes32[] public anchoredIds;
    address public controller = address(0xC017);
    address public rootAgent = address(0xA001);
    address public childAgent = address(0xA002);
    uint256 internal counter;

    constructor(DelegationRegistry _registry) {
        registry = _registry;
    }

    function anchorRoot(uint64 ttl) external {
        uint64 bounded = uint64(bound(ttl, 60, registry.MAX_TTL_SECONDS()));
        bytes32 id = keccak256(abi.encodePacked("inv-root", ++counter));
        vm.prank(controller);
        registry.anchorRoot(
            id,
            controller,
            rootAgent,
            childAgent,
            keccak256("inv-issuer"),
            keccak256("inv-subject"),
            keccak256("inv-caps"),
            keccak256("inv-cred"),
            uint64(block.timestamp) + bounded
        );
        anchoredIds.push(id);
    }

    function revokeByIndex(uint256 idx) external {
        if (anchoredIds.length == 0) return;
        bytes32 id = anchoredIds[idx % anchoredIds.length];
        if (!registry.isRevoked(id)) {
            vm.prank(controller);
            registry.revoke(id);
        }
    }

    function anchoredCount() external view returns (uint256) {
        return anchoredIds.length;
    }
}

contract DelegationRegistryInvariantTest is Test {
    DelegationRegistry internal registry;
    RegistryHandler internal handler;

    function setUp() public {
        registry = new DelegationRegistry();
        handler = new RegistryHandler(registry);
        targetContract(address(handler));
    }

    function invariant_RevokedOrExpiredNeverActiveAndDepthBounded() public view {
        uint256 count = handler.anchoredCount();
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = handler.anchoredIds(i);
            DelegationRegistry.Record memory rec = registry.getRecord(id);
            assertLe(rec.depth, registry.MAX_CHAIN_DEPTH());
            if (rec.revoked || block.timestamp >= rec.expiresAt) {
                assertFalse(registry.isActive(id));
            }
        }
    }
}

