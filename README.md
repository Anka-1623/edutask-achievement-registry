# EduTask AchievementRegistry

The Solidity contract behind [EduTask](https://edutask.app)'s verifiable student achievements, on Avalanche C-Chain (Fuji testnet).

A mentor or an institution approves an achievement, the EduTask backend writes a record, and anyone can check it. No name, ID or school is written on-chain, only keyed hashes, an achievement type and a short system-written sentence.

This repository contains the contract only. The EduTask application is a private codebase.

## Versions

| Version | Address on Fuji (chain id 43113) | Status |
|---|---|---|
| **v5** | [`0xffA82B8AaFC21dB7eaFF1F2DD1b55cc5eC1b6Cd1`](https://testnet.snowtrace.io/address/0xffA82B8AaFC21dB7eaFF1F2DD1b55cc5eC1b6Cd1) | Release candidate. Closes the four issues below. **Not audited** |
| v4 | [`0x1abD52fec0f7D1E188f13de049D61E4AAFf319f8`](https://testnet.snowtrace.io/address/0x1abD52fec0f7D1E188f13de049D61E4AAFf319f8) | Holds the existing test records. Superseded by v5 |

Both are compiled with solc 0.8.24, optimizer off.

| Path | What it is |
|---|---|
| `contracts/v4/`, `contracts/v5/` | The exact source of each deployed contract |
| `test/AchievementRegistry.t.sol` | Foundry tests: the issues reproduced on v4, then shown closed on v5 |
| `scripts/verify_deployed.py` | Compiles both sources and compares them with the bytecode on Fuji |

## Check it yourself

```bash
pip install py-solc-x
python3 scripts/verify_deployed.py   # source here == bytecode on Fuji
forge test                           # behaviour, and each issue before and after
```

## What v5 changes

These were found in our own review of v4 in November 2026.

1. **Merkle proofs.** v4's `verifyInclusion` accepts an internal node as if it were a record, and the root does not commit to the batch size. v5 hashes records, internal nodes and the root in separate domains, binds the root to the record count, and checks the proof length.
2. **Token interface.** v4 reports ERC-721 but `getApproved` and `isApprovedForAll` are missing, and ERC-5192 is not implemented. v5 has the full ERC-721 function set, the metadata extension and ERC-5192 `locked`. Every transfer and approval still reverts.
3. **Revocation.** v4 cannot mark a record invalid. v5 adds `revokeCertificate` and `revokeBatchLeaf`. It is permanent, the record stays readable, and a minted badge is burned.
4. **Ownership transfer.** v4 moves ownership in one call, so a mistyped address locks the owner out. In v5 the new owner must accept.

v5 also lets the owner switch the day-to-day signer off (`setCertifier(address(0))`), and `tokenURI` names the contract it belongs to.

`verifyInclusion` answers inclusion only. To know whether a batch record still stands, also read `batchLeafRevokedAt`.

## How it works

- **`certify`** stores one record: `studentHash`, `dataHash`, type, description, timestamp.
- **`anchorBatch`** stores one Merkle root for many records. **`verifyInclusion`** checks a record against it.
- **`mintBadge`** optionally issues a non-transferable badge for a record.
- **Roles.** `owner` manages roles, `certifier` signs day-to-day writes.
- The contract is immutable (no proxy) and holds no funds (no `payable` function).

## Status

Testnet only, and **not independently audited**. An audit comes before any mainnet deployment. Every record written so far is a test record. Live numbers, with test and real records counted separately: [edutask.app/blockchain](https://edutask.app/blockchain).

**v4 is retired.** It stays readable so its existing test records can be verified. Do not rely on any v4 record written after 18 December 2026. v5 uses new keys, with owner and certifier on separate accounts.

Found something? Please open an issue.

## License

MIT
