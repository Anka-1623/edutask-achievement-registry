// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title EduTask Achievement Registry (Kozalak Hub / Avalanche Team1 grant, 2026-07-25)
/// @notice Records mentor-approved student achievements as an immutable,
/// publicly verifiable registry on Avalanche C-Chain, and optionally mints a
/// non-transferable (soulbound) badge to a student-supplied wallet address.
/// No student PII is ever stored on-chain: only keyed hashes the backend
/// computes and a short, system-built description (never a mentor's free text).
///
/// v5 (2026-12-30) closes the four findings of the November 2026 review:
///   F4 Merkle leaves and inner nodes are hashed in separate domains, and the
///      anchored root commits to the number of records in the batch.
///   F5 the badge implements the full ERC-721 surface it advertises, plus
///      ERC-5192 ("locked"), instead of claiming ERC-721 with parts missing.
///   F6 a record or a batch leaf can be revoked. History is never rewritten:
///      the record stays readable and carries the time it was revoked.
///   F7 two-step ownership transfer.
/// Self-contained, no external imports, so it can be pasted directly into
/// Snowtrace's "Verify and Publish" flow without remapping issues.
contract AchievementRegistry {
    address public owner;
    /// @dev 2026-09-13 security audit fix: transferOwnership() used to move
    /// `owner` in a single call with no confirmation step — a typo'd address
    /// (or pasting the wrong one) would permanently and irrecoverably brick
    /// every onlyOwner action (including transferOwnership itself) with no
    /// way back, since nothing here can mint or reassign `owner` except
    /// `owner`. This risk is not hypothetical: the project's own B1 hardening
    /// plan is to eventually call transferOwnership() to hand `owner` to a
    /// multi-sig (see CLAUDE.md / blockchain grant memory) — exactly the kind
    /// of one-off, high-stakes address entry where a typo is most likely.
    /// pendingOwner + acceptOwnership() below (mirrors OpenZeppelin's
    /// Ownable2Step) makes that transfer two-step: the new address must
    /// actively confirm it controls itself before `owner` actually moves, so
    /// a mistyped address just fails to confirm instead of permanently
    /// locking the contract.
    address public pendingOwner;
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
    mapping(uint256 => uint256) private certificateRevokedAt;             // certificateId => timestamp, 0 if valid
    mapping(uint256 => mapping(bytes32 => uint256)) private leafRevokedAt; // batchId => leaf => timestamp

    /// @notice Merkle construction used by anchorBatch()/verifyInclusion().
    /// Contracts before v5 have no such constant and use scheme 1.
    uint256 public constant MERKLE_SCHEME = 2;

    event CertificateIssued(uint256 indexed certificateId, bytes32 indexed studentHash, string achievementType);
    event BadgeMinted(uint256 indexed certificateId, address indexed to);
    event CertificateRevoked(uint256 indexed certificateId);
    event BatchLeafRevoked(uint256 indexed batchId, bytes32 indexed leaf);
    event CertifierChanged(address indexed previousCertifier, address indexed newCertifier);
    /// @dev ERC-5192. Emitted once at mint; a badge is never unlocked.
    event Locked(uint256 tokenId);
    event OwnershipTransferInitiated(address indexed currentOwner, address indexed pendingOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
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

    /// @notice Step 1 of 2: nominates newOwner. `owner` does NOT change yet —
    /// newOwner must call acceptOwnership() to confirm it controls that
    /// address before the transfer actually takes effect. Callable again to
    /// change the nominee before it accepts (e.g. correcting a typo).
    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "zero address");
        pendingOwner = newOwner;
        emit OwnershipTransferInitiated(owner, newOwner);
    }

    /// @notice Step 2 of 2: only the nominated address can call this,
    /// completing the transfer. A typo'd/inaccessible address in
    /// transferOwnership() above simply never confirms — owner stays put
    /// instead of being permanently lost.
    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        address previousOwner = owner;
        owner = pendingOwner;
        pendingOwner = address(0);
        emit OwnershipTransferred(previousOwner, owner);
    }

    /// @notice Owner-only: repoints the day-to-day certifier signer (e.g. to
    /// a fresh hot wallet) without touching owner/admin control. The zero
    /// address is allowed on purpose: if the hot key leaks, the owner can
    /// switch it off at once and name a replacement later.
    function setCertifier(address newCertifier) external onlyOwner {
        emit CertifierChanged(certifier, newCertifier);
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

    /// @notice Marks a record as revoked, permanently. The record itself stays
    /// readable. An already minted badge is burned, so no wallet keeps
    /// showing a credential that no longer stands.
    function revokeCertificate(uint256 certificateId) external onlyOwnerOrCertifier {
        require(certificateId < certificates.length, "no such certificate");
        require(certificateRevokedAt[certificateId] == 0, "already revoked");
        certificateRevokedAt[certificateId] = block.timestamp;
        emit CertificateRevoked(certificateId);
        address holder = badgeOwner[certificateId];
        if (holder != address(0)) {
            delete badgeOwner[certificateId];
            badgeBalance[holder] -= 1;
            emit Transfer(holder, address(0), certificateId);
        }
    }

    /// @notice 0 if the record is valid, otherwise when it was revoked.
    function revokedAt(uint256 certificateId) external view returns (uint256) {
        require(certificateId < certificates.length, "no such certificate");
        return certificateRevokedAt[certificateId];
    }

    // ---- Soulbound badge (opt-in) ----
    // A student can ask the backend to mint their already-issued certificate
    // as a badge into a wallet address they control. The badge is
    // intentionally non-transferable — this is a credential, not a
    // tradeable asset (keeps it out of any secondary-market/order-book
    // territory under Turkish crypto-asset rules).

    function mintBadge(uint256 certificateId, address to) external onlyOwnerOrCertifier {
        require(certificateId < certificates.length, "no such certificate");
        require(certificateRevokedAt[certificateId] == 0, "revoked");
        require(to != address(0), "zero address");
        require(badgeOwner[certificateId] == address(0), "already minted");
        badgeOwner[certificateId] = to;
        badgeBalance[to] += 1;
        emit Transfer(address(0), to, certificateId);
        emit Locked(certificateId);
        emit BadgeMinted(certificateId, to);
    }

    function name() external pure returns (string memory) {
        return "EduTask Achievement";
    }

    function symbol() external pure returns (string memory) {
        return "EDUTASK";
    }

    /// @notice ERC-5192: every existing badge is permanently locked.
    function locked(uint256 tokenId) external view returns (bool) {
        require(badgeOwner[tokenId] != address(0), "no badge");
        return true;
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
    /// v5: the URI names this contract. Ids restart at 0 on every deployment,
    /// so without it a badge would show another contract's record as soon as
    /// the backend moves to a newer address.
    function tokenURI(uint256 tokenId) external view returns (string memory) {
        require(badgeOwner[tokenId] != address(0), "no badge");
        return string(abi.encodePacked(
            "https://edutask.app/api/mentorai/certificates/", _toString(tokenId),
            "/metadata?contract=", _toHexAddress(address(this))
        ));
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7  // ERC-165
            || interfaceId == 0x80ac58cd  // ERC-721
            || interfaceId == 0x5b5e139f  // ERC-721 Metadata
            || interfaceId == 0xb45a3c0e; // ERC-5192
    }

    function transferFrom(address, address, uint256) external pure {
        revert("soulbound: non-transferable");
    }

    function safeTransferFrom(address, address, uint256) external pure {
        revert("soulbound: non-transferable");
    }

    function safeTransferFrom(address, address, uint256, bytes calldata) external pure {
        revert("soulbound: non-transferable");
    }

    function approve(address, uint256) external pure {
        revert("soulbound: non-transferable");
    }

    function setApprovalForAll(address, bool) external pure {
        revert("soulbound: non-transferable");
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        require(badgeOwner[tokenId] != address(0), "no badge");
        return address(0);
    }

    function isApprovedForAll(address, address) external pure returns (bool) {
        return false;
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
    /// worth of certificates. Returns the batch's id. `merkleRoot` must
    /// already commit to `certificateCount`, see verifyInclusion().
    function anchorBatch(
        bytes32 merkleRoot,
        string calldata periodLabel,
        uint256 certificateCount
    ) external onlyOwnerOrCertifier returns (uint256 batchId) {
        require(merkleRoot != bytes32(0), "empty root");
        require(certificateCount > 0, "empty batch");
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

    /// @notice Leaf of one record in a batch, see api/core/merkle.py.
    function leafHash(bytes32 studentHash, bytes32 dataHash, string calldata achievementType)
        external pure returns (bytes32)
    {
        return keccak256(abi.encodePacked(bytes1(0x00), studentHash, dataHash, achievementType));
    }

    /// @notice Anyone can check that a leaf was included in a batch. This
    /// answers inclusion only: a revoked leaf was still included, so a caller
    /// that cares whether the record stands must also read batchLeafRevokedAt().
    /// @dev Scheme 2: leaf = H(0x00 | record), node = H(0x01 | sorted pair),
    /// root = H(0x02 | count | tree root). The proof length must equal the
    /// depth of a tree with that many records, so an inner node can never be
    /// passed off as a leaf, and a duplicated last record changes the root.
    function verifyInclusion(uint256 batchId, bytes32 leaf, bytes32[] calldata proof) public view returns (bool) {
        require(batchId < batches.length, "no such batch");
        BatchAnchor storage b = batches[batchId];
        if (proof.length != _treeDepth(b.certificateCount)) return false;
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 sibling = proof[i];
            computed = computed <= sibling
                ? keccak256(abi.encodePacked(bytes1(0x01), computed, sibling))
                : keccak256(abi.encodePacked(bytes1(0x01), sibling, computed));
        }
        return keccak256(abi.encodePacked(bytes1(0x02), b.certificateCount, computed)) == b.merkleRoot;
    }

    /// @notice Revokes one record of a batch, permanently. Records anchored in
    /// a batch have no certificate id of their own, so they are named by their
    /// leaf, and the proof shows the leaf really belongs to the batch.
    function revokeBatchLeaf(uint256 batchId, bytes32 leaf, bytes32[] calldata proof) external onlyOwnerOrCertifier {
        require(verifyInclusion(batchId, leaf, proof), "not in batch");
        require(leafRevokedAt[batchId][leaf] == 0, "already revoked");
        leafRevokedAt[batchId][leaf] = block.timestamp;
        emit BatchLeafRevoked(batchId, leaf);
    }

    /// @notice 0 if not revoked, otherwise when. Says nothing about inclusion.
    function batchLeafRevokedAt(uint256 batchId, bytes32 leaf) external view returns (uint256) {
        require(batchId < batches.length, "no such batch");
        return leafRevokedAt[batchId][leaf];
    }

    function _treeDepth(uint256 count) private pure returns (uint256 depth) {
        while (count > 1) {
            count = count / 2 + count % 2;
            depth++;
        }
    }

    function _toHexAddress(address account) private pure returns (string memory) {
        bytes16 symbols = "0123456789abcdef";
        uint160 value = uint160(account);
        bytes memory buffer = new bytes(42);
        buffer[0] = "0";
        buffer[1] = "x";
        for (uint256 i = 41; i > 1; i--) {
            buffer[i] = symbols[value & 0xf];
            value >>= 4;
        }
        return string(buffer);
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
