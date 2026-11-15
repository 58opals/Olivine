# Offline complete-block integrity API

The `block` library module parses a complete raw BCH block payload for the two pinned [chain profiles](ChainProfile.md). It implements body syntax, transaction identity, CTOR and Merkle integrity in Olivine-owned pure safe Rust/std with zero third-party dependencies. [One-shot block acquisition](BlockDownload.md) supplies complete checksum/header-bound owned payloads that can borrow this parser. The separate [offline wallet scanner](Scanning.md) publishes selected-chain accounting and undo; the [bounded coordinator](Synchronization.md) implements explicit synchronization and checked eligibility, and the foreground runtime adds passive reconciliation of known admitted payments through the same acquisition/parser. Actual host/live qualification remains pending. The executable retains its legacy headers-client/replay modes and their ordinary-message limits alongside that runtime.

## Input, ownership and resources

`Block::parse(payload, expected_header, limits)` receives an already available byte slice and the exact `[u8;80]` header supplied by the accepted chain or fixed checkpoint. It compares all header bytes and requires complete payload consumption. The caller must establish that header's chain/profile/context separately. A rejected body does not mutate or invalidate its header; another peer may supply the correct body.

`Block<'a>` and `ParsedTransaction<'a>` own their parsed record collections and borrow raw bytes/scripts from the caller's payload. Their constructors/collections are immutable through the public API. The caller retains the payload while using those views; the parser does not copy whole scripts or create a second raw block. It reuses the neutral `transaction::Outpoint`, without imposing the [generated-payment](Transactions.md) constructor's script/count/sequence/fee rules.

`Limits { max_block_bytes, max_records }` is trusted local resource configuration. Defaults permit 32,000,000 encoded bytes and 262,144 combined transaction/input/output records. Count feasibility and the aggregate record budget are checked before fallible vector reservations. Budget/allocation refusal returns `Error::ResourceLimit`; it does not declare the block/header consensus-invalid or establish an empty wallet balance. The absolute payload ceiling remains 2,000,000,000 bytes. The default byte budget is neither an ABLA limit nor a guarantee to parse every valid block: either local budget can make a larger or denser body unavailable.

This slice API is not a network frame reader. The separate acquisition API validates message lengths/checksums and uses bounded streaming/spooling before obtaining a parser buffer; the parser does not allocate a peer-advertised whole frame. Parser conformance itself supplies no transport, disk-durability or supported-host qualification.

## Preserved public data

| Model | Public observations |
| --- | --- |
| `Block` | `header()`, raw/internal `hash()`, complete `raw_bytes()`, ordered immutable `transactions()` |
| `ParsedTransaction` | raw/internal `txid()`, `version()`, `lock_time()`, immutable `inputs()`/`outputs()`, exact `raw_bytes()`, `is_coinbase()` |
| `ParsedInput` | `previous_output`, exact `unlocking_script`, arbitrary serialized `sequence` |
| `ParsedOutput` | Native `amount_sat`, full `serialized_script` including any token prefix, remaining `locking_script`, and optional typed `token` |
| `TokenData` | Raw category bytes, fungible `amount`, optional NFT capability and borrowed commitment bytes |
| `NftCapability` | `Immutable`, `Mutable` or `Minting`; absence of an NFT is distinct from an immutable NFT |

Hashes are raw SHA256d output/wire-order bytes; reverse them for conventional displayed hex. CTOR compares the non-coinbase transaction IDs in numeric/reversed-raw-byte order, equivalent to ascending displayed IDs. This differs from the payment planner's specified raw-byte selection tie order. Coinbase is exempt from CTOR; duplicate transaction IDs are still refused across the complete body.

## Selected-interval checks

Both fixed checkpoints follow upgrade 12. The parser accepts versions 1 and 2, arbitrary u32 input sequences/locktime, nonempty inputs/outputs and transactions of exactly 65 through 1,000,000 bytes. Native output values and their per-transaction sum must be within `0..=21_000_000 * 100_000_000`. Zero values, non-P2PKH scripts, output counts above two and input counts above 100 can be valid parsed forms. The VM's 10,000-byte execution limit is not a serialized-output-script limit; oversized unspendable scripts are retained when the transaction size permits them.

The first transaction must have the coinbase form: one null previous outpoint (all-zero txid and index `0xffffffff`), 2–100 unlocking bytes and no token outputs. Later transactions refuse null and repeated input outpoints. Canonical CompactSize encodings, count/length feasibility, exact transaction/body boundaries and checked amounts protect parsing. The complete Merkle root must match the header. Equal real sibling pairs are mutation before odd padding at every level; a valid odd final leaf is duplicated only for tree construction. Matching the root alone cannot excuse duplicate transactions or mutation.

For a selected Chipnet body strictly after its branch's Faster Blocks activation ancestor, the scanner also rejects the forbidden coinbase shape. The four fields are version 1, locktime zero, final input sequence and total output of at least 25 BCH. All four must coincide. The check uses the authenticated branch and is separate from standalone body parsing. [Supported rule intervals](ChainProfile.md#bounded-rule-interval)

Only a leading `0xef` in an output's serialized script introduces a CashToken prefix. The parser validates its category, amount/NFT/commitment flags and immutable/mutable/minting capabilities, canonical positive amount through `i64::MAX`, and present commitment lengths 1–128. Absent amount/commitment mean zero/empty without consuming an encoded field. Category bytes may be all zero; the remaining locking script may be empty or unknown. Malformed leading prefixes fail and never become plain BCH. A valid token-wrapped P2PKH output remains explicitly token-bearing; matching its locking script cannot remove that classification. [The source inventory](References/chain.json) pins the exact post-upgrade-12 token and transaction rules, including the 128-byte commitment bound.

These checks establish body syntax and commitments for an explicitly assumed-valid selected chain. They do not establish Script/signature execution, previous-output existence/value or token conservation/genesis rights, maturity/finality/sequence locks, BIP34 height, subsidy, ABLA history/full consensus, current global chain knowledge or wallet scan coverage. Header admission and wallet readiness retain their owning boundaries in [ChainProfile](ChainProfile.md).

## Independent conformance

The [fixture inventory](../tests/fixtures/README.md#contextual-chain-and-scanner-reference-data) records complete independent transaction/input/output/token facts for the existing public checkpoint block and synthetic boundary cases. Cargo tests use only packaged literals and Rust std. The historical body contains 29 transactions, 85 inputs, 91 outputs and 47 token outputs, including two 100-byte NFT commitments and five token-wrapped P2PKH scripts. Its six same-block dependencies include children before parents; parsing does not yet apply wallet scan effects or prove a spendable balance.
