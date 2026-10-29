# Independent agent runtime specification, version 1

Status: wallet runtime specified, not implemented. [Cryptographic primitives](Primitives.md) and linear ASERT/contextual-header validation are implemented foundations, exposed through the Rust library and the [README's read-only replay command](../README.md#read-only-contextual-header-replay). Fork-aware storage, block scanning, custody, wallet signing/payments and CLI/MCP wallet authority remain unimplemented.

## Implementation principle and scope

Olivine owns the implementation from scratch in pure Rust, with no third-party normal, development, build or target-specific code dependencies. Rust's toolchain, standard library and explicitly supported operating-system services are the platform foundation. No vendored library, C/C++ implementation, FFI wrapper, external cryptographic executable, hosted wallet or mandatory indexer substitutes for Olivine's implementation. Specifications and static independent test vectors are references, not implementation dependencies.

The first profile is one new dedicated Bitcoin Cash wallet, one account and plain non-token P2PKH receive/change addresses. An external software agent can inspect synchronized confirmed funds, allocate a receive address and prepare/submit a payment under an owner-issued grant. An independent human owner controls unlock, grants, revocation, policy, exact-payment approval and recovery. Olivine does not host or orchestrate language models.

One persistent authority owns keys, authoritative state, synchronization, authorization and relay admission. CLI clients and a stdio MCP adapter use that authority; they do not open its store, retain signing keys or become independent wallet writers. Disconnecting an adapter does not cancel a durable operation or revoke a grant. No personal-wallet migration, seed sharing, analytics or tracking is part of this profile.

## Platform and build profile

| Item | Version 1 contract |
| --- | --- |
| Rust | Rust/Cargo 1.99.1, edition 2024; locked offline resolution. Changing the selected compiler requires affected vector/build review. |
| Primary deployment target | `x86_64-unknown-linux-gnu`, Ubuntu 24.04 LTS, local ext4 storage. Kernel random-device readiness and filesystem durability are qualified on the actual selected host. |
| Development/CLI target | `aarch64-apple-darwin`, macOS 27.2, local APFS storage. No Apple app/helper, entitlement, Keychain, Secure Enclave or Developer Program prerequisite is introduced. |
| Filesystem boundary | One operator-owned local directory, private permissions, exclusive stable companion lock and one active writer. Network, cloud-synchronized, removable and copy-on-write snapshot-restore deployments are not qualified by this profile. APFS use does not imply support for restoring old APFS snapshots. |
| Startup | Explicit foreground runtime start. No service registration or automatic installation. Startup is locked until successful owner authentication/unlock and state reconciliation. |
| Entropy | Read exactly the required bytes from `/dev/random` on Linux, and `/dev/urandom` on macOS, using supported OS semantics. Retry interrupted reads; an error, unexpected EOF or failed prerequisite prevents the dependent effect. No timestamp/PID fallback. |

These are selected qualification targets, not observed runtime passes. Platform support requires its own build, entropy, storage/crash and lifecycle evidence. An absent target cannot be replaced by a different platform's successful tests.

## Normative product contracts

| Contract | Owns |
| --- | --- |
| [Chain profile](ChainProfile.md) | Mainnet/checkpoint/context, bounded rule interval, chipnet identity, direct block scanning, trust/resource limits and reference fixtures |
| [Wallet format](WalletFormat.md) | Key derivation, password KDF, encryption/AAD, authoritative snapshot and recovery-package contents, publication and restoration limits |
| [Local protocol](LocalProtocol.md) | Owner/integration credentials, local framing and authentication, typed requests/results, request identity, approval/revocation, relay allowance and MCP projection |
| [Protocol records](ProtocolRecords.md) | Exact durable record fields, public projections, balance subsets, preview/approval identities and pagination |
| [Reference inventory](References/README.md) | Exact source revisions, source-byte hashes, static fixture provenance and required independent vector coverage |

The local network tags are `1` for BCH mainnet and `2` for the specified chipnet fork. They are unsigned 32-bit little-endian values in cryptographic/binary transcripts. They are not P2P magic bytes. Genesis, address prefix or wire magic alone cannot distinguish the selected chipnet fork from all other test networks; the complete chain profile applies.

## Wallet and payment profile

The owner receives a new 32-byte OS-random BIP32 seed, held only by the authority under the encrypted-state contract. Its birthday is the selected network profile's exact fixed checkpoint height/hash, scanned inclusively. This conservative first profile accepts the full-block download/scan cost from that checkpoint; it does not silently adopt the current tip as its starting history. Supported forks descend that checkpoint, so its birthday identity remains stable. Mainnet derivation is `m/44'/145'/0'/0/i` for receive and `m/44'/145'/0'/1/i` for change; the distinct chipnet wallet uses `m/44'/1'/0'/0/i` and `m/44'/1'/0'/1/i`. Child indices are non-hardened, `0 <= i < 2^31`; invalid BIP32 candidates are skipped and the actual chosen index/frontier is persisted. Seed reuse between these wallets is excluded. No mnemonic normalization, BIP39, extended-key export, external seed import or legacy-address encoding is required. Commit each allocated child index and request binding before revealing its address. Preserve high-water marks across ordinary restart and chain reorganisation.

Use compressed secp256k1 public keys and BCH Schnorr signatures with the exact BCH nonce domain and verification rules. BIP340 is a different algorithm and is excluded. The only initial signing serialization is non-token `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`). Verify each generated signature against its actual input digest before any relay admission. Unsupported scripts or token-bearing outputs are excluded from spend selection and reported explicitly.

| Payment field | Version 1 rule |
| --- | --- |
| Network and recipient | One explicit, checksum-valid CashAddr with the correct profile prefix and ordinary P2PKH type; mixed-case, prefixless, token-aware and unsupported recipient types are rejected. |
| Amount | A positive decimal integer number of satoshis, with checked arithmetic and BCH money-range validation. Floating point never decides custody or fees. |
| Spend readiness | Only confirmed, mature, fully scanned, non-token and unreserved UTXOs. Ordinary outputs need at least one selected-chain confirmation; coinbase maturity follows the pinned consensus rule of 100 blocks. Reorganisations can remove this support. |
| Transaction | Version 2; `nLockTime = 0`; each input sequence `0xffffffff`; exactly one recipient output first and at most one internally derived P2PKH change output second. Preserve the selected input order and use canonical CompactSize encoding. Block-level CTOR does not define this output order. |
| Selection and resource bound | Consider eligible UTXOs by ascending satoshi value, then raw transaction-ID bytes, then output index; choose the first sufficient prefix, at most 100 inputs. A fragmented or insufficient set reports its actual blocker; the wallet does not silently consolidate or change the payment. |
| Fee | Fixed 1 satoshi per serialized byte; no caller fee override or fee-estimation service. Use the actual serialized size. This is a selected relay policy, not guaranteed peer admission or confirmation. |
| Change and dust | The pinned default P2PKH dust threshold is 546 satoshis. Include change when it remains at least 546 after the two-output fee; otherwise use one output and report the exact remaining input value as the actual fee. Require at least the one-output size fee and reject a dust recipient. Dust is relay policy, not a consensus assertion. |

The 1 satoshi/byte and 546-satoshi defaults follow BCHN v29.2.0's 1,000-satoshi/kB relay/dust policy and ordinary 34-byte P2PKH output accounting. No spending budget, recipient allowlist, lifetime ceiling or fee ceiling is added to the grant model. The actual inputs, recipient, amount, change, fee and signed transaction are immutable once bound for submission; a changed plan needs a new, provably unsubmitted operation and any newly required approval.

An active autonomous prepare/submit grant covers the full available BCH balance of its named account, including later deposits, until expiry or revocation. `approvalRequired` is an optional wallet policy enforced by the authority. The owner and agent interfaces explain that authorization is continuing hot-wallet authority, not a snapshot of the balance at enrollment.

## Chain, storage and recovery limits

The first chain view starts from an explicit trusted checkpoint with authenticated predecessor context and selected ASERT anchor parameters. It validates required targets, applicable header time rules, PoW, accumulated chainwork and supported forks, then scans every complete selected-chain block from the wallet's durable birthday. Complete transaction-list/Merkle checks and block-wide output/spend handling protect scanner coverage, including BCH transaction ordering and CashToken exclusion. Missing/oversized/unavailable blocks leave scan readiness incomplete, not an authoritative zero balance.

This is an assumed-valid-chain wallet scanner, not a full consensus validator. Header/Merkle checks do not validate every script or prove a peer has disclosed the current globally best chain. The explicit checkpoint, supported rule interval, peer availability/withholding and OS clock remain trust boundaries. Unsupported upgrades stop dependent readiness rather than silently applying old rules.

The software-custody profile trusts the local OS/operator and intact authoritative storage. A locked runtime exposes no wallet secret or signing capability. Once unlocked, keys remain in the authority for unattended authorized operation until lock or exit. There is no claim of protected memory, guaranteed erasure, same-user hostile-process isolation, hardware custody or malicious whole-store rollback detection. Local encryption and fsync cannot make an older valid snapshot distinguishable without an independent nonrollback anchor.

Snapshot publication, address disclosure, grant/revocation acknowledgment and relay admission use the [wallet format](WalletFormat.md). Recorded uncertain payments keep their durable per-account gate. Timeouts, missing chain/mempool observations and adapter reconnection cannot erase a liability, invent a replacement payment or replenish a relay allowance. Revocation is ordered against the actual transport handoff; it cannot recall an already handed-off or durably ambiguous attempt.

Recognized restore, clone, incomplete discovery/history or ambiguous publication enters restricted recovery. Seed/path/birthday material alone does not recover allocation frontiers, grants, revocations, request identity or all previously signed transactions. A finite empty address gap is not complete-discovery evidence. Recovery does not automatically re-enable autonomous same-seed spending.

## Acceptance before a spend-capable release

| Boundary | Required independent proof |
| --- | --- |
| Cryptography | Published/pinned positive and rejection vectors, independent signature/digest/derivation checks, arithmetic/encoding boundaries, tamper rejection, nonce/key separation and supported-target side-channel review |
| Chain/scanner | Authenticated checkpoint/context, required-target/time/chainwork agreement, fork selection, complete-block/Merkle and CTOR effects, token exclusion, resource failure, scan/undo/restart/reorganisation equivalence |
| Custody | Supported-host entropy, protected unlock input, encrypted publication and fault points, exclusive writer, intact-state restart, recovery frontiers/history restrictions and no secret result/log leakage |
| Authority/payments | Cross-adapter gate exclusion, request-key replay/conflict, exact approval, grant expiry/rotation/revocation versus handoff, immutable bytes, bounded same-transaction relay, lost replies, restart and restored restrictions after lost confirmation/conflict evidence |
| Interfaces | Bounded parser/framing negatives, authentication transcript separation, exact CLI/MCP behavior, actual independent-host protocol negotiation and discovery, disconnect/reconnect and owner control under integration failure |
| Deployment/live boundaries | Exact target/compiler/source/fixture identities, dependency-free offline build/tests, local filesystem/lifecycle evidence, separately bounded public read-only networking and non-value network exercises before any real-value qualification |

No funding, live key creation, installation, protocol-host setup or transaction broadcast is implied by this specification. Those behaviors require implementation and concrete qualification of the selected target/state. Full historical validation, additional networks, remote hosting, exchange trading, generic scripts, token spending and optional Apple clients require their own product contracts.
