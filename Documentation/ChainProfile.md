# BCH chain and wallet scanning profile

Status: contextual headers, ASERT, relative work/branch selection, separate durable contextual snapshots, [offline complete-block integrity](Blocks.md) and [bounded one-shot block acquisition](BlockDownload.md) are implemented in the Rust library. Durable [offline wallet scan/history/undo](Scanning.md) and bounded [contextual header acquisition](HeaderDownload.md) are implemented; [bounded synchronization and clock/freshness](Synchronization.md) are implemented, alongside the [bounded authenticated foreground wallet runtime and local clients](Runtime.md). The [read-only replay command](../README.md#read-only-contextual-header-replay) and legacy downloader retain their existing contracts; neither automatically selects the new graph/store. These components establish no full node, live network qualification or payment readiness. The [owner wallet core](Wallet.md) retains historical diagnostics and separately checks live evidence against both durable stores.

The machine-readable constants, source hashes, fixture provenance and reference-vector inventory are in [References/chain.json](References/chain.json). Bitcoin Cash Node **v29.2.0**, commit [`07576013c91ff4a3a74acd85f189c69121cdad1b`](https://github.com/bitcoin-cash-node/bitcoin-cash-node/tree/07576013c91ff4a3a74acd85f189c69121cdad1b), is the pinned implementation reference. Its code is a reference, not a linked, vendored or runtime dependency.

## Two explicit network identities

| Field | Mainnet | Chipnet validation profile |
| --- | --- | --- |
| Product network name | `mainnet` | `chipnet` |
| Wallet-format network tag | `1` | `2` |
| BCHN chain identifier | `main` | `chip` |
| P2P message magic, wire bytes | `e3e1f3e8` | `e2b7daaf` |
| Default P2P port | `8333` | `48333` |
| Reference node RPC port | `8332` | `48332` |
| CashAddr prefix | `bitcoincash` | `bchtest` |
| Genesis displayed hash | `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f` | `000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b` |
| Fixed trusted checkpoint height | `970892` | `325627` |
| Checkpoint displayed hash | `000000000000000000e76270e57f4ebbd2b282db46a1695984935126c0a68cd8` | `000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069` |
| First new header height | `970893` | `325628` |
| First new header's preceding MTP | `1790790309` | `1790712360` |

These constants come from the pinned [`chainparams.cpp`](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/07576013c91ff4a3a74acd85f189c69121cdad1b/src/chainparams.cpp) and [`chainparamsbase.cpp`](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/07576013c91ff4a3a74acd85f189c69121cdad1b/src/chainparamsbase.cpp). RPC ports identify the reference deployment; the Olivine profile uses direct P2P and does not require that RPC service.

Chipnet is the selected non-value validation network. It shares its genesis, P2P magic and CashAddr prefix with testnet4, so those facts alone cannot identify it. Bind the selected profile, wallet-format network tag, post-fork checkpoint, credentials, stores and exact endpoints. The published chipnet fork checkpoint is height `115252`, displayed hash `00000000040ba9641ba98a37b2e5ceead38e4e2930ac8f145c8094f94c708727`; the later checkpoint above fixes the intended history. Do not infer network identity from `bchtest:` or a node's claimed name, or substitute testnet4 for chipnet.

## Bounded rule interval

Both profiles begin after their fixed checkpoints in the post-upgrade-12 rule interval. The first mainnet upgrade-12 block is `951145`, following the height-`951144` predecessor whose MTP reaches `1778846400`. Chipnet's corresponding first block is `279792`, following predecessor `279791` at MTP `1763208000`.

The supported intervals have these branch-local boundaries:

| Network | Exclude a candidate when its parent's 11-header MTP is at least | UTC boundary |
| --- | --- | --- |
| Mainnet | `1810382400` | 2027-05-15 12:00:00 UTC |
| Chipnet | `1826280000` | 2027-11-15 12:00:00 UTC |

Each boundary is evaluated against the median timestamp of the candidate parent's eleven-header window. Reaching an unsupported boundary pauses new header admission, wallet scanning and dependent spending. Historical reads remain available under their normal owner and client checks. Keep the wallet and matching header store and use a compatible Olivine release before resuming across an unsupported boundary. A fork at or below a fixed checkpoint requires an explicit profile or recovery decision.

Chipnet's first block whose own median time reaches `1794744000` is its branch's activation ancestor and last 600-tick block. Its child and later descendants use the 60-tick interval. Chain replay derives the activation ancestor separately for every branch. Olivine implements this bounded rule interval from the accepted specification and BCHN's announced Chipnet preview. The new interval has local reference-vector evidence. Public-peer qualification and compatibility with a later tagged BCHN release require their own checks. [Accepted Faster Blocks specification](https://gitlab.com/0353F40E/fablous/-/blob/2b15bb825adf84d82aab2100fc1cc38479d59666/readme.md#specification) · [Pinned BCHN preview](https://gitlab.com/cculianu/bitcoin-cash-node/-/commit/3e6827e95c7a17497e09ac15556debd116dea1d0) · [BCHN announcement](https://bitcoincashnode.org/en/newsroom/2026-11-14_opinion_on_faster_blocktime)

The local graph and wallet capacity limits can be reached before the rule interval ends. The boundary dates describe contextual rule support and do not guarantee continuous operation through those dates.

## Header and chain contract

Authenticate the complete 80-byte checkpoint header against its fixed displayed hash. Each context fixture contains that header and its ten immediate predecessors, oldest first. Verify their lengths, hashes, previous-hash linkage and declared-target proof of work; the trusted checkpoint binds the preceding chain of hashes. Do not treat an HTTPS provider's reported heights, difficulty or chainwork as independent authority. The predecessor context supplies the median of the previous eleven timestamps for the first new header; it does not prove every earlier contextual consensus rule.

For each new supported descendant, require:

1. Its previous hash names the correct branch parent and its signed header version is at least `4`.
2. Its compact target is nonzero, nonnegative, nonoverflowing and no greater than `00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff`; its double-SHA256 hash is no greater than that target.
3. Its `nBits` equals the required compact target computed with the network's ASERT parameters and applicable minimum-difficulty rule, rather than trusting the declared value.
4. Its timestamp is strictly greater than the median timestamp of its eleven predecessors.
5. At new admission, its timestamp is no more than `7200` seconds ahead of the supplied healthy OS Unix UTC clock. An invalid/unavailable clock pauses new admission and dependent effects; a future-dated header is temporarily deferred and must not permanently poison its branch.
6. Its parent MTP remains below the profile's upper rule boundary.

The future-time input is a disclosed local admission dependency. BCHN supplies an adjusted-time input to the corresponding check; Olivine's first profile uses its supported OS clock and must qualify that admission behavior without claiming a network-wide trusted clock. Deterministic storage replay revalidates the stored profile, linkage, required targets, MTP, proof of work and other time-independent rules without reapplying today's wall clock to previously admitted headers. A bad or regressed clock pauses new admission and dependent effects; it does not permanently invalidate stored headers that were already admitted.

| ASERT input | Mainnet | Chipnet |
| --- | --- | --- |
| Anchor height | `661647` | `16844` |
| Anchor `nBits` | `0x1804dafe` | `0x1d00ffff` |
| Anchor **parent** timestamp | `1605447844` | `1605451779` |
| Ideal block spacing | `600` seconds | `600` seconds before activation, `60` after |
| Half-life | `172800` seconds | `3600` seconds |
| Minimum-difficulty exception | Disabled | Candidate timestamp **strictly greater than** parent timestamp plus twice the next interval uses `0x1d00ffff` |

Activated Chipnet uses tick distance from the original anchor and scales the target by the anchor-to-next interval ratio after the integer shift and before the target clamp and compact conversion. The half-life and anchor stay the same. Branch selection derives work from the accepted compact target. The reference inventory records the preview and preserves the earlier ASERT references. [Preview target arithmetic](https://gitlab.com/cculianu/bitcoin-cash-node/-/blob/3e6827e95c7a17497e09ac15556debd116dea1d0/src/pow.cpp) · [Reference inventory](References/chain.json)

### Implemented linear validator API

`asert::calculate_asert(reference_bits, spacing, time_diff, height_diff, half_life)` returns the exact compact target or a typed parameter/reference-target/arithmetic error. It uses checked integer arithmetic, including negative fixed-point rounding and the minimum/maximum target clamps. It does not select a network or authenticate its caller's inputs.

`contextual::Validator::new(Profile::Mainnet | Profile::Chipnet, context)` authenticates exactly eleven 80-byte headers, oldest first, to that profile's fixed checkpoint. It validates predecessor hash linkage and declared PoW; it does not independently revalidate pre-checkpoint consensus or derive the old ASERT anchor from this short window. `replay_batch(&headers)` applies deterministic descendant checks. `admit_batch(&headers, Clock::Healthy(unix_seconds))` adds the future-time admission boundary; `Clock::Unavailable` fails explicitly. The caller is responsible for supplying a trustworthy healthy clock. Both methods stage bounded validator state and advance it only if the complete supplied batch passes. `tip_height()`, `tip_hash()` and `profile()` expose the accepted tip; hashes use 32 wire-order bytes.

The linear `Validator` itself has no persistence or branch graph. The separate graph/store below builds on it. The read-only command accepts only the pinned profiles and explicit context, streams descendant files in bounded batches and reports success only after the entire source has passed, including any legacy snapshot checksum. It does not publish a contextual store. Header tests execute all twelve packaged ASERT datasets (14,000 arithmetic cases) and the full mainnet/chipnet fixture sequences, including chipnet's reset/return wrapper; additional rejection/admission tests cover batch atomicity and the profile boundaries.

### Implemented work, branch selection and contextual store

Work per header is `floor(2^256 / (target + 1))`. Start a relative work sum at zero at the common trusted checkpoint; an unauthenticated absolute work value from a provider is unnecessary. Prefer a supported branch with strictly greater validated accumulated work; retain the incumbent on equal work. Comparisons across different checkpoints are outside this profile. Reconcile and atomically publish the selected branch and wallet scan state before exposing new spend readiness. An observed peer tip or an empty `headers` response proves neither network-wide best-chain selection nor freshness.

`chainwork::Work::from_compact(bits)` computes exact 256-bit work from a valid BCH compact target; `checked_add` refuses accumulation overflow. Byte conversion is explicitly little-endian. `chain::Chain::new(profile, context)` starts the authenticated checkpoint at relative work zero. `replay_batch` and `admit_batch` validate each new node against its authenticated parent's contextual state before inserting it. A duplicate is idempotent; an unknown parent, invalid descendant, oversized batch or capacity/overflow failure advances none of the batch. The graph retains at most 65,536 descendants and accepts at most 2,000 records per batch. These local bounds report resource refusal, not consensus invalidity.

An `Update` reports the previous/selected tip, common ancestor, detached hashes from tip toward the fork, and attached hashes from fork toward the new tip. A shorter branch may win with more validated work. Only strictly greater work changes selection. These are header-derived transitions; no wallet undo or authority mutation is performed here.

`chain_store::ChainStore::create(path, profile, context)` publishes a new separate `OLIVCHN1` file without overwriting an existing target. `open` requires matching explicit profile/context, validates the complete length/checksum and replays all stored headers before exposing state. Stored insertion order reproduces equal-work incumbency; a selected-tip marker inconsistent with replay is rejected. Each update stages the entire graph and publishes a synced complete sibling snapshot under the stable writer lock. After rename, the in-memory graph/sequence reflect the installed candidate; successful durability acknowledgment still requires directory sync. A sync failure latches uncertain durability and prevents further publication until explicit reopen. The candidate remains inspectable under that uncertainty and cannot establish dependent readiness. Removed/replaced lock identities and changed source snapshots are refused.

An open store retains the validated snapshot inode and length. Ordinary `verify_current` checks the stable lock and named inode, streams every actual byte through the checksum with a fixed buffer, checks the retained validated digest and exact EOF, and checks source metadata and lock again after reading. It does not repeat contextual header replay for unchanged content. Metadata equality never skips content hashing. Same-inode changes, recomputed checksums, identical-byte inode replacement and changes during a read are refused by the active holder; explicit reopen performs full validation before adopting an existing source. Internally published snapshots adopt only the owned temporary inode. These checks preserve the trusted OS/store boundary and do not establish hostile whole-store rollback detection.

Contextual header snapshot format 2 uses a 104-byte prefix. Its first 72 bytes retain magic `OLIVCHN1` (8), format word (u32, now `2`), network tag (u32), checkpoint height (u32), context count `11` (u32), descendant count (u64 at offset 24), sequence (u64 at offset 32), and selected tip hash (32 wire-order bytes at offset 40). A known-graph download-cursor hash follows at offset 72 (32 bytes); an interior node is valid. Integers are little-endian. Eleven context headers follow, then accepted 80-byte descendant headers in insertion order, then one 32-byte double-SHA256 of all preceding bytes. Strict format 1 reads use the original 72-byte prefix and derive a legacy cursor from insertion order without rewriting on open. New publications write format 2. Cursor-only acquired-batch progress publishes atomically without changing work selection; existing public replay/admit no-op semantics remain unchanged. The complete length is `104 + 880 + 80 * count + 32` for format 2, or `72 + 880 + 80 * count + 32` for legacy format 1. It is corruption detection under the trusted-store model, not hostile rollback protection.

Independent work literals and complete mainnet/chipnet file goldens protect the arithmetic/bytes. Actual fixture-header tests cover graph validation, atomic refusal and deterministic reopen. Synthetic already-validated private branch-core cases protect greater-work/equal-work selection; they do not claim mined competing-fork integration. A real child-process interruption after syncing an unpublished temporary file leaves the old snapshot authoritative; a private post-rename directory-sync fault tests the terminal uncertainty contract. Public forks and physical power-loss qualification remain separate.

The format 2 byte layout is unchanged for Faster Blocks. During reopen, contextual replay recalculates each branch's activation ancestor from the stored headers. Releases bounded at the original Chipnet cutoff refuse to reopen a store containing descendants admitted under the new rules.

The [isolated Chipnet reorg fixture](../tests/fixtures/chipnet-reorg-m2d3-v1.json) supplies exact headers and complete bodies for a local production-path check. The archived checkpoint and first descendant form the common path. Two locally mined siblings at 325629 have equal work under the pinned target, and a locally mined extension at 325630 adds work to the second branch. The fixture expects the incumbent selection to survive the tie while the download cursor advances, then expects the exact detach and attach when the extension wins. The fork bodies were produced solely for this fixture. See the [provenance and static expectations](../tests/fixtures/README.md#isolated-chipnet-reorg-fixture).

The owning check admitted both branches through the ordinary contextual validator and verified the exact work and selected transition. The [wallet and loopback check](Synchronization.md#verification-boundary) exercised the corresponding rollback and intact reopen. This is isolated historical and fixture data, without a public fork or a claim of full script validation.

### Existing linear store compatibility

The existing `OLIVHDR1` format remains a linear checkpoint-relative store with linkage and declared-target proof-of-work checks. Its bytes and validation guarantees are unchanged by this profile. Missing authenticated predecessor context must not silently upgrade its guarantees, reinterpret its checkpoint or modify its file. A future contextual import must use the exact matching checkpoint and network/profile, validate every stored descendant under that profile and its authenticated context, and publish separate versioned contextual state. Failure leaves the original file intact and supplies no contextual-readiness claim. Do not add a cache framework or an implicit in-place migration for this transition.

## Complete-block acquisition and scanner

The [offline body API](Blocks.md) implements the bounded parser/token/CTOR/Merkle subset below. It receives an already available payload and exact expected accepted/checkpoint header, returns immutable borrowed public data after its complete body checks, and cannot mutate header or wallet state. [One-shot acquisition](BlockDownload.md) supplies bounded framing, checksum/header binding and unlinked scratch storage for such bytes. Its owned payload still requires explicit body parsing; the owner’s separate offline scan/undo path publishes accounting, while the [bounded coordinator](Synchronization.md) separately owns explicit synchronization; background scheduling and authority/client exposure remain pending. Neither transport nor parsing alone establishes scan coverage.

Request raw complete `block` messages by the exact hashes of accepted headers. A newly created wallet's durable birthday is exactly its selected profile's fixed checkpoint height and hash: mainnet `970892` or chipnet `325627`, with the corresponding hash in the network table. Scan **inclusively**, beginning with that complete checkpoint block and continuing through every selected-chain block. Authenticate the checkpoint body against its fixed header and Merkle commitment; this does not admit a new pre-checkpoint header or expand the supported header interval. All supported forks descend from the fixed checkpoint, so the stored birthday height/hash remains unchanged during every supported reorganisation. There is no pre-checkpoint discovery claim.

Initial catch-up therefore downloads and scans the full blocks from the checkpoint through the selected tip, including blocks predating new-key creation. This is a deliberate bandwidth and processing cost that grows as the checkpoint ages; a fresh wallet is not permission to skip those blocks or advance its birthday. Ordinary intact-state restart resumes the retained coherent scan position rather than silently choosing a newer start. Retain the birthday and receive/change derivation frontiers. A restored wallet without sufficient coverage cannot adopt the current tip as its birthday or claim a complete balance.

The 24-byte P2P envelope commits a payload length and four-byte SHA256d checksum. Retain the `2097152`-byte limit for ordinary non-block payloads and `2000`-header response limit. Raw full-block payloads instead have the pinned absolute hard ceiling of **2,000,000,000 bytes**. Validate framing and length before allocation; use bounded streaming/spooling, not an allocation of the advertised frame size. Disk/memory/time limits can make scanning unavailable; a smaller local resource budget must not label a potentially valid block consensus-invalid.

Before Faster Blocks, the ABLA base is `32,000,000` bytes on Mainnet and `2,000,000` bytes on Chipnet. The Faster Blocks preview rescales Chipnet limits with the cadence. Olivine's local body limits protect resources. ABLA history and full consensus block-size validation remain with the validating peer under the assumed-valid-chain model.

For a complete body, require exact payload consumption, canonical CompactSize encodings, bounded transaction/input/output/script counts and lengths, the supported transaction syntax and checked amounts. The selected post-upgrade-9 interval has a `65`-byte transaction minimum and `1,000,000`-byte maximum. Verify transaction IDs, the complete Merkle root and mutation and duplicate checks. For Chipnet blocks after the branch activation ancestor, the scanner also rejects the forbidden version-1 coinbase shape with zero locktime, final input sequence and at least 25 BCH in total outputs. A corrupt or rejected body leaves its independently authenticated header intact.

CTOR does not order parent transactions before children. Compute block-wide creations and spends, including spends of outputs created later in the serialized block; a same-block spent output must never appear spendable. Identify CashToken prefixes and exclude token-bearing outputs from the BCH-only selectable set while retaining an explicit unsupported-token projection. Do not reinterpret the prefix as ordinary P2PKH bytecode or burn tokens through BCH coin selection. Unknown script families are outside the wallet's selectable profile, not proof that their containing block is invalid.

Persist the selected block hash and height, wallet-relevant records and reversible chain deltas as one authoritative transition. Reorganisation undo reverses **only chain-derived UTXO and confirmation views**. It must never rewind grants, revocation generations, request bindings, revealed receive/change allocation frontiers, signing history, immutable payment bytes or relay-attempt counters. Removed confirmations reopen the existing payment's uncertainty and restrictions; they do not create a new payment or replenish retry authority.

Spend readiness requires the selected chain and complete scan to be coherent and current, with a candidate UTXO confirmed, mature, non-token, controlled by the supported wallet script and unreserved. Coinbase maturity uses at least 60,000 ticks between creation and the next block, equivalent to 100 blocks at the original 600-tick interval. Public confirmations still count actual blocks. The wallet constructs version-2 transactions with zero locktime and final sequences. General script and locktime validation of peer transactions stays within the validating peer assumption. [Wallet accounting](Scanning.md) · [Transaction construction](Transactions.md)

## Transaction policy reference

The initial constructed transaction uses version `2`, lock time `0`, final input sequence `0xffffffff`, non-token P2PKH inputs, one non-token P2PKH recipient and optional own change. It signs with BCH Schnorr and `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`). The [offline transaction/planner APIs](Transactions.md) implement these byte/policy mechanisms, while actual eligibility, change allocation and durable payment authority remain separate. This narrows the generated wallet transaction; it does not narrow all transactions the block parser must understand.

The initial fee-rate policy is `1` satoshi per byte with no caller override. BCHN's pinned default minimum relay fee is `1000` satoshis per kilobyte. Its dust policy uses the same `1000` satoshis per kilobyte reference rate and a `148`-byte estimated input even when the generated transaction uses Schnorr: a `34`-byte ordinary P2PKH output yields `3 * (34 + 148) = 546` satoshis. Values **below** `546` are dust under this default; exactly `546` is allowed. Dust and relay fees are **policy**, not consensus, and the selected rate guarantees neither acceptance by every peer nor confirmation. Use the actual serialized transaction length and report the actual resulting fee; any sub-dust change treatment belongs to the payment construction contract and exact approval.

See pinned [`policy.cpp`](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/07576013c91ff4a3a74acd85f189c69121cdad1b/src/policy/policy.cpp), [`policy.h`](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/07576013c91ff4a3a74acd85f189c69121cdad1b/src/policy/policy.h), [`validation.h`](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/07576013c91ff4a3a74acd85f189c69121cdad1b/src/validation.h) and [`consensus.h`](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/07576013c91ff4a3a74acd85f189c69121cdad1b/src/consensus/consensus.h).

## Static fixtures and implementation acceptance

The manifest records both exact hexadecimal-file SHA-256 and decoded-byte SHA-256. New public blockchain fixtures were obtained as historical HTTPS data, not through an Olivine P2P session. Provider claims are not bootstrap authority: each serialized context was independently hashed and linked to a checkpoint fixed by the primary reference. These preparation checks are static data-integrity evidence only.

| Fixture | Fixed content and distinct purpose |
| --- | --- |
| [`mainnet-970882-970892.headers.hex`](../tests/fixtures/mainnet-970882-970892.headers.hex) | Eleven headers ending at the fixed mainnet checkpoint; supplies first-descendant MTP context. |
| [`mainnet-970893-970900.hex`](../tests/fixtures/mainnet-970893-970900.hex) | Existing eight mined mainnet descendants; preserve their earlier provenance and hashing evidence. |
| [`chipnet-325617-325627.headers.hex`](../tests/fixtures/chipnet-325617-325627.headers.hex) | Eleven headers ending at the independently fixed chipnet checkpoint. |
| [`chipnet-325628-325635.headers.hex`](../tests/fixtures/chipnet-325628-325635.headers.hex) | Eight linked chipnet descendants, including the minimum-difficulty reset at `325630` and return to ASERT at `325631`. |
| [`mainnet-970892.block.hex`](../tests/fixtures/mainnet-970892.block.hex) | Exact `18755`-byte complete checkpoint block: `29` transactions, `47` token-bearing outputs and real CTOR child-before-parent references. |
| [`chipnet-reorg-m2d3-v1.json`](../tests/fixtures/chipnet-reorg-m2d3-v1.json) | Exact body and header pins for the archived Chipnet checkpoint and first descendant, plus three isolated proof-of-work bodies with independent selection, accounting and reconnect expectations. |
| [`tempnet-327977-328004.headers.hex`](../tests/fixtures/tempnet-327977-328004.headers.hex) | Twenty-eight historical experiment headers, including the last 600-tick block, the first 60-tick block and the return from minimum difficulty to ASERT. The test binds the experiment's activation boundary locally. The product has no Tempnet profile. |

The mainnet checkpoint block's non-coinbase displayed transaction IDs are sorted by CTOR. Its Merkle root is `e82c45c5f8a438b94c9fda1be3da59ca90a2b00a2b0ba7ede242a7b71fdb4222`, with no detected Merkle mutation. Zero-based transaction index `17` spends a parent at `27`, and `23` spends a parent at `24`; scanning in serialized topological order would be incorrect. The original serialized header, body and Merkle commitment remain unchanged. This public block is a parser/scanner fixture, not a wallet-funded or signing fixture.

The twelve ASERT vector files are pinned to QA-assets commit `e1a6a9d4b0cc701b9fdd57204a4d611af419b3d0`. They cover arithmetic under a `172800`-second half-life; some intentionally use algorithm inputs beyond the supported wire-height or valid timestamp interval. Keep algorithm vectors distinct from admissible full-header sequences. They do not by themselves qualify chipnet's one-hour half-life and strict minimum-difficulty wrapper.

Before the chain/scanner implementation is accepted, require independent expected results for checkpoint/context corruption, compact-target and accumulated-work boundaries, MTP equality, admission-only future-time deferral, clock-independent deterministic replay, signed version checks, chipnet reset/return, greater-work and equal-work branches, checkpoint and rule-interval stops, frame corruption, Merkle mutation, transaction length/count failures, CTOR net effects, token exclusion, atomic scan/undo, restart, and interrupted resource-limited downloads. Contextual-import cases must reject missing/mismatching context or profile and invalid descendants while preserving the original `OLIVHDR1` file. Preserve immutable non-chain authority during every reorg case. The manifest links source unit cases and generators as references; no external implementation is required by repository builds, tests or shipped operation.

This is a wallet-oriented scanner over an explicitly assumed-valid selected chain. It removes indexer omission within a completely scanned interval, subject to its parsing/commitment checks and cryptographic assumptions. It does not independently validate every script, all consensus rules or earlier history, prove absence of peer eclipse/withholding, or establish the complete global mempool. Full historical consensus validation and stronger deployment claims require their own implementation and acceptance.
