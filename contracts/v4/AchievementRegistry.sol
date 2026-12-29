// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title EduTask Achievement Registry (Kozalak Hub / Avalanche Team1 grant, 2026-07-25)
/// @notice Records mentor-approved student achievements as an immutable,
/// publicly verifiable registry on Avalanche C-Chain, and optionally mints a
/// non-transferable (soulbound) badge to a student-supplied wallet address.
/// No student PII is ever stored on-chain — only a hash the backend computes
/// and the free-text achievement description a mentor wrote themselves.
/// Self-contained, no external imports, so it can be pasted directly into
/// Snowtrace's "Verify and Publish" flow without remapping issues.
contract AchievementRegistry {
    address public owner;
    /// @dev Separate day-to-day signer for certify()/mintBadge()/anchorBatch()
    /// so `owner` can move to a multi-sig (rare admin-only actions) without
    /// forcing every automated, synchronous mentor-approval write through a
    /// multi-sig propose/confirm/execute flow. Starts equal to owner; the
    /// owner can point it elsewhere later with setCertifier(). See the
    /// project's B1 hardening note (CLAUDE.md / blockchain grant memory).
    address public certifier;

    struct Certificate {
        bytes32 studentHash;
        bytes32 dataHash;
        string achievementType;
        string description;
        uint256 approvedAt;
    }

    Certificate[] private certificates;
    mapping(uint256 => address) private badgeOwner;   // certificateId => wallet, 0x0 if unclaimed
    mapping(address => uint256) private badgeBalance;

    event CertificateIssued(uint256 indexed certificateId, bytes32 indexed studentHash, string achievementType);
    event BadgeMinted(uint256 indexed certificateId, address indexed to);
    // ERC-721-shaped mint event so wallets (Core, MetaMask) index the badge —
    // see mintBadge() below for why transfers are disabled.
    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier onlyOwnerOrCertifier() {
        require(msg.sender == owner || msg.sender == certifier, "not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
        certifier = msg.sender;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "zero address");
        owner = newOwner;
    }

    /// @notice Owner-only: repoints the day-to-day certifier signer (e.g. to
    /// a fresh hot wallet) without touching owner/admin control.
    function setCertifier(address newCertifier) external onlyOwner {
        require(newCertifier != address(0), "zero address");
        certifier = newCertifier;
    }

    /// @notice Backend-only write: a mentor approved this in the app, the
    /// backend computed studentHash/dataHash, this call is what makes the
    /// approval tamper-evident. Returns the certificate's id.
    function certify(
        bytes32 studentHash,
        bytes32 dataHash,
        string calldata achievementType,
        string calldata description
    ) external onlyOwnerOrCertifier returns (uint256 certificateId) {
        certificates.push(Certificate({
            studentHash: studentHash,
            dataHash: dataHash,
            achievementType: achievementType,
            description: description,
            approvedAt: block.timestamp
        }));
        certificateId = certificates.length - 1;
        emit CertificateIssued(certificateId, studentHash, achievementType);
    }

    function getCertificate(uint256 certificateId) external view returns (
        bytes32 studentHash,
        bytes32 dataHash,
        string memory achievementType,
        string memory description,
        uint256 approvedAt
    ) {
        require(certificateId < certificates.length, "no such certificate");
        Certificate storage c = certificates[certificateId];
        return (c.studentHash, c.dataHash, c.achievementType, c.description, c.approvedAt);
    }

    function certificateCount() external view returns (uint256) {
        return certificates.length;
    }

    // ---- Soulbound badge (opt-in) ----
    // A student can ask the backend to mint their already-issued certificate
    // as a badge into a wallet address they control. The badge is
    // intentionally non-transferable — this is a credential, not a
    // tradeable asset (keeps it out of any secondary-market/order-book
    // territory under Turkish crypto-asset rules).

    function mintBadge(uint256 certificateId, address to) external onlyOwnerOrCertifier {
        require(certificateId < certificates.length, "no such certificate");
        require(to != address(0), "zero address");
        require(badgeOwner[certificateId] == address(0), "already minted");
        badgeOwner[certificateId] = to;
        badgeBalance[to] += 1;
        emit Transfer(address(0), to, certificateId);
        emit BadgeMinted(certificateId, to);
    }

    function ownerOf(uint256 tokenId) external view returns (address) {
        address o = badgeOwner[tokenId];
        require(o != address(0), "no badge");
        return o;
    }

    function balanceOf(address holder) external view returns (uint256) {
        require(holder != address(0), "zero address");
        return badgeBalance[holder];
    }

    /// @dev Points at EduTask's ERC-721-style JSON metadata endpoint
    /// (api/core/certificate_metadata.py) so wallets (Core, MetaMask)
    /// render this soulbound badge as a real card — name/image/description
    /// — instead of a bare link. The on-chain record above (getCertificate)
    /// is still the actual source of truth; this is only what wallet UIs
    /// display. Redeployed 2026-09-04 to fix this: the previous version
    /// pointed at https://edutask.vercel.app (an unrelated third-party app
    /// that happens to share the name — see reference_edutask_production_domain)
    /// and at an HTML page rather than JSON, for its entire lifetime.
    function tokenURI(uint256 tokenId) external pure returns (string memory) {
        return string(abi.encodePacked("https://edutask.app/api/mentorai/certificates/", _toString(tokenId), "/metadata"));
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x80ac58cd || interfaceId == 0x01ffc9a7; // ERC721, ERC165
    }

    function transferFrom(address, address, uint256) external pure {
        revert("soulbound: non-transferable");
    }

    function safeTransferFrom(address, address, uint256) external pure {
        revert("soulbound: non-transferable");
    }

    function approve(address, uint256) external pure {
        revert("soulbound: non-transferable");
    }

    // ---- Batch anchoring (Faz 2, 2026-07-29) ----
    // A periodic alternative to certify(): a period's worth of
    // mentor-approved certificates are hashed into Merkle leaves off-chain
    // (see api/core/merkle.py) and only the root is anchored here — one tx
    // covers many certificates instead of one tx (and one studentHash
    // reveal) per certificate. certify() is untouched and still available
    // for "verify this one certificate immediately, no batching delay".

    struct BatchAnchor {
        bytes32 merkleRoot;
        string periodLabel;
        uint256 certificateCount;
        uint256 anchoredAt;
    }

    BatchAnchor[] private batches;

    event BatchAnchored(uint256 indexed batchId, bytes32 merkleRoot, string periodLabel, uint256 certificateCount);

    /// @notice Backend-only write: anchors one Merkle root for a period's
    /// worth of certificates. Returns the batch's id.
    function anchorBatch(
        bytes32 merkleRoot,
        string calldata periodLabel,
        uint256 certificateCount
    ) external onlyOwnerOrCertifier returns (uint256 batchId) {
        batches.push(BatchAnchor({
            merkleRoot: merkleRoot,
            periodLabel: periodLabel,
            certificateCount: certificateCount,
            anchoredAt: block.timestamp
        }));
        batchId = batches.length - 1;
        emit BatchAnchored(batchId, merkleRoot, periodLabel, certificateCount);
    }

    function getBatch(uint256 batchId) external view returns (
        bytes32 merkleRoot,
        string memory periodLabel,
        uint256 certificateCount,
        uint256 anchoredAt
    ) {
        require(batchId < batches.length, "no such batch");
        BatchAnchor storage b = batches[batchId];
        return (b.merkleRoot, b.periodLabel, b.certificateCount, b.anchoredAt);
    }

    function batchCount() external view returns (uint256) {
        return batches.length;
    }

    /// @notice Anyone can verify a leaf (keccak256(abi.encodePacked(
    /// studentHash, dataHash, achievementType)), see api/core/merkle.py)
    /// was included in a given batch's Merkle root — standard sorted-pair
    /// proof walk, no external library (kept self-contained per the
    /// contract-level note above).
    function verifyInclusion(uint256 batchId, bytes32 leaf, bytes32[] calldata proof) external view returns (bool) {
        require(batchId < batches.length, "no such batch");
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 sibling = proof[i];
            computed = computed <= sibling
                ? keccak256(abi.encodePacked(computed, sibling))
                : keccak256(abi.encodePacked(sibling, computed));
        }
        return computed == batches[batchId].merkleRoot;
    }

    function _toString(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0";
        uint256 temp = value;
        uint256 digits;
        while (temp != 0) {
            digits++;
            temp /= 10;
        }
        bytes memory buffer = new bytes(digits);
        while (value != 0) {
            digits -= 1;
            buffer[digits] = bytes1(uint8(48 + value % 10));
            value /= 10;
        }
        return string(buffer);
    }
}
