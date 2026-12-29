// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AchievementRegistry as V4} from "../contracts/v4/AchievementRegistry.sol";
import {AchievementRegistry as V5} from "../contracts/v5/AchievementRegistry.sol";

/// Calls the registry from a different address than the test contract.
contract Caller {
    function call(address target, bytes calldata data) external returns (bool ok) {
        (ok, ) = target.call(data);
    }
}

contract AchievementRegistryTest {
    V4 v4;
    V5 v5;
    Caller other;

    function setUp() public {
        v4 = new V4();
        v5 = new V5();
        other = new Caller();
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    // ---- Behaviour ----

    function test_certify_stores_the_record() public {
        uint256 id = v4.certify(keccak256("s"), keccak256("d"), "weekly_goal", "Weekly goal reached");
        (bytes32 s, bytes32 d, string memory t, string memory text, uint256 at) = v4.getCertificate(id);
        assert(s == keccak256("s") && d == keccak256("d"));
        assert(keccak256(bytes(t)) == keccak256("weekly_goal"));
        assert(keccak256(bytes(text)) == keccak256("Weekly goal reached"));
        assert(at == block.timestamp && v4.certificateCount() == 1);
    }

    function test_strangers_cannot_write() public {
        v4.certify(keccak256("s"), keccak256("d"), "t", "x");
        assert(!other.call(address(v4), abi.encodeCall(v4.certify, (bytes32(0), bytes32(0), "t", "x"))));
        assert(!other.call(address(v4), abi.encodeCall(v4.anchorBatch, (bytes32(0), "p", 1))));
        assert(!other.call(address(v4), abi.encodeCall(v4.mintBadge, (0, address(other)))));
        assert(!other.call(address(v4), abi.encodeCall(v4.setCertifier, (address(other)))));
        assert(!other.call(address(v4), abi.encodeCall(v4.transferOwnership, (address(other)))));
    }

    function test_certifier_can_write_but_not_manage_roles() public {
        v4.setCertifier(address(other));
        assert(other.call(address(v4), abi.encodeCall(v4.certify, (bytes32(0), bytes32(0), "t", "x"))));
        assert(!other.call(address(v4), abi.encodeCall(v4.setCertifier, (address(this)))));
        assert(!other.call(address(v4), abi.encodeCall(v4.transferOwnership, (address(other)))));
    }

    function test_badge_mints_once_and_cannot_move() public {
        uint256 id = v4.certify(keccak256("s"), keccak256("d"), "t", "x");
        v4.mintBadge(id, address(other));
        assert(v4.ownerOf(id) == address(other) && v4.balanceOf(address(other)) == 1);
        (bool again, ) = address(v4).call(abi.encodeCall(v4.mintBadge, (id, address(this))));
        assert(!again);
        assert(!other.call(address(v4), abi.encodeCall(v4.transferFrom, (address(other), address(this), id))));
    }

    function test_batch_inclusion() public {
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        uint256 id = v4.anchorBatch(_pair(a, b), "2026-12", 2);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = b;
        assert(v4.verifyInclusion(id, a, proof));
        assert(!v4.verifyInclusion(id, keccak256("not in batch"), proof));
    }

    // ---- v4: the four issues, reproduced ----

    function test_v4_issue_1_internal_node_accepted_as_leaf() public {
        bytes32 left = _pair(keccak256("a"), keccak256("b"));
        bytes32 right = _pair(keccak256("c"), keccak256("d"));
        uint256 id = v4.anchorBatch(_pair(left, right), "2026-12", 4);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = right;
        assert(v4.verifyInclusion(id, left, proof)); // `left` is not a certificate
    }

    function test_v4_issue_2_erc721_is_partial() public {
        assert(v4.supportsInterface(0x80ac58cd)); // claims ERC-721
        assert(!v4.supportsInterface(0xb45a3c0e)); // ERC-5192 not implemented
        (bool ok, ) = address(v4).call(abi.encodeWithSignature("getApproved(uint256)", 0));
        assert(!ok);
        (ok, ) = address(v4).call(abi.encodeWithSignature("isApprovedForAll(address,address)", address(this), address(other)));
        assert(!ok);
    }

    function test_v4_issue_4_ownership_moves_in_one_step() public {
        v4.transferOwnership(address(0xdead));
        assert(v4.owner() == address(0xdead)); // no confirmation, no way back
    }

    // ---- contracts/v5: two-step ownership ----

    function test_v5_ownership_needs_acceptance() public {
        v5.transferOwnership(address(0xdead));
        assert(v5.owner() == address(this)); // a mistyped address changes nothing
        v5.transferOwnership(address(other)); // correct the nominee
        assert(other.call(address(v5), abi.encodeCall(v5.acceptOwnership, ())));
        assert(v5.owner() == address(other) && v5.pendingOwner() == address(0));
    }

    function test_v5_only_the_nominee_can_accept() public {
        v5.transferOwnership(address(0xdead));
        assert(!other.call(address(v5), abi.encodeCall(v5.acceptOwnership, ())));
        assert(v5.owner() == address(this));
    }

    // ---- contracts/v5: issues 1 to 3 closed ----

    function _node(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b
            ? keccak256(abi.encodePacked(bytes1(0x01), a, b))
            : keccak256(abi.encodePacked(bytes1(0x01), b, a));
    }

    function _root(uint256 count, bytes32 tree) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x02), count, tree));
    }

    function _v5Batch() internal returns (uint256 id, bytes32 leaf, bytes32[] memory proof) {
        leaf = v5.leafHash(keccak256("s"), keccak256("d"), "weekly_goal");
        proof = new bytes32[](1);
        proof[0] = v5.leafHash(keccak256("s2"), keccak256("d2"), "weekly_goal");
        id = v5.anchorBatch(_root(2, _node(leaf, proof[0])), "2026-12", 2);
    }

    function test_v5_issue_1_internal_node_is_rejected() public {
        bytes32 left = _node(keccak256("a"), keccak256("b"));
        bytes32 right = _node(keccak256("c"), keccak256("d"));
        uint256 id = v5.anchorBatch(_root(4, _node(left, right)), "2026-12", 4);
        bytes32[] memory shortProof = new bytes32[](1);
        shortProof[0] = right;
        assert(!v5.verifyInclusion(id, left, shortProof));
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = keccak256("b");
        proof[1] = right;
        assert(v5.verifyInclusion(id, keccak256("a"), proof));
    }

    function test_v5_issue_1_root_commits_to_the_batch_size() public {
        bytes32 tree = _node(_node(keccak256("a"), keccak256("b")), _node(keccak256("c"), keccak256("c")));
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = keccak256("b");
        proof[1] = _node(keccak256("c"), keccak256("c"));
        assert(v5.verifyInclusion(v5.anchorBatch(_root(3, tree), "p", 3), keccak256("a"), proof));
        // Same root, wrong count claimed at anchoring time: nothing verifies.
        assert(!v5.verifyInclusion(v5.anchorBatch(_root(3, tree), "p", 4), keccak256("a"), proof));
    }

    function test_v5_issue_2_token_interface_is_complete() public {
        uint256 id = v5.certify(keccak256("s"), keccak256("d"), "t", "x");
        v5.mintBadge(id, address(other));
        assert(v5.supportsInterface(0x01ffc9a7) && v5.supportsInterface(0x80ac58cd));
        assert(v5.supportsInterface(0x5b5e139f) && v5.supportsInterface(0xb45a3c0e));
        assert(!v5.supportsInterface(0xffffffff));
        assert(v5.locked(id) && v5.getApproved(id) == address(0));
        assert(!v5.isApprovedForAll(address(other), address(this)));
        assert(!other.call(address(v5), abi.encodeCall(v5.transferFrom, (address(other), address(this), id))));
        assert(!other.call(address(v5), abi.encodeCall(v5.approve, (address(this), id))));
        assert(!other.call(address(v5), abi.encodeCall(v5.setApprovalForAll, (address(this), true))));
        (bool ok, ) = address(v5).call(abi.encodeCall(v5.locked, (99)));
        assert(!ok);
    }

    function test_v5_issue_3_revoked_record_stays_readable_and_badge_burns() public {
        uint256 id = v5.certify(keccak256("s"), keccak256("d"), "t", "x");
        v5.mintBadge(id, address(other));
        assert(v5.revokedAt(id) == 0);
        v5.revokeCertificate(id);
        assert(v5.revokedAt(id) == block.timestamp && v5.balanceOf(address(other)) == 0);
        (bytes32 s, , , , ) = v5.getCertificate(id);
        assert(s == keccak256("s"));
        (bool ok, ) = address(v5).call(abi.encodeCall(v5.ownerOf, (id)));
        assert(!ok);
        (ok, ) = address(v5).call(abi.encodeCall(v5.mintBadge, (id, address(other))));
        assert(!ok);
        (ok, ) = address(v5).call(abi.encodeCall(v5.revokeCertificate, (id)));
        assert(!ok);
    }

    function test_v5_issue_3_batch_record_can_be_revoked() public {
        (uint256 id, bytes32 leaf, bytes32[] memory proof) = _v5Batch();
        (bool ok, ) = address(v5).call(abi.encodeCall(v5.revokeBatchLeaf, (id, keccak256("junk"), proof)));
        assert(!ok); // only a record that is really in the batch
        v5.revokeBatchLeaf(id, leaf, proof);
        assert(v5.batchLeafRevokedAt(id, leaf) == block.timestamp);
        assert(v5.batchLeafRevokedAt(id, proof[0]) == 0);
        assert(v5.verifyInclusion(id, leaf, proof)); // inclusion is history, it does not change
    }

    function test_v5_strangers_cannot_revoke() public {
        v5.certify(keccak256("s"), keccak256("d"), "t", "x");
        (uint256 id, bytes32 leaf, bytes32[] memory proof) = _v5Batch();
        assert(!other.call(address(v5), abi.encodeCall(v5.revokeCertificate, (0))));
        assert(!other.call(address(v5), abi.encodeCall(v5.revokeBatchLeaf, (id, leaf, proof))));
    }

    function test_v5_owner_can_switch_the_certifier_off() public {
        v5.setCertifier(address(other));
        v5.setCertifier(address(0));
        assert(!other.call(address(v5), abi.encodeCall(v5.certify, (bytes32(0), bytes32(0), "t", "x"))));
        v5.certify(bytes32(0), bytes32(0), "t", "x"); // the owner still can
    }
}
