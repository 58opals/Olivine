# Olivine

Olivine is independently implemented Bitcoin Cash software written in Rust. Its mainnet headers client connects to one explicitly selected trusted peer, starting from an explicitly supplied trusted checkpoint.

Olivine completes a `version`/`verack` handshake and downloads batches of up to 2,000 headers. It verifies BCH mainnet message magic, payload bounds, checksums, canonical length encodings, header linkage and each header's proof of work against its declared target. With `--headers-file`, it saves progress locally and resumes from the saved tip. `--sync` catches up automatically, while `--watch` continues polling for new headers. Without either mode, it downloads one batch and exits.

The peer still supplies consensus and chain selection for the network downloader. That path checks proof of work against each header's declared target, but does not compute BCH's required difficulty or validate timestamps or accumulated chainwork. The supplied checkpoint remains a trust anchor. A response that does not extend the checkpoint or saved tip stops the download; there is no automatic fork selection or reorganisation recovery. Sync/watch modes retry recognized transient transport failures against the same configured endpoint. Protocol, checksum, proof-of-work, local input and storage failures stop immediately; restart with the same file and original checkpoint to resume.

The proof-of-work check decodes the header's compact `nBits` target, rejects zero, negative, overflowing or above-mainnet-limit targets, and requires the header's double-SHA256 hash to be no greater than that target. It uses BCH mainnet's exact limit, `00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff`. Checking a declared target alone does not establish that it is the difficulty required at that height.

## Implementation principles

Olivine implements its functionality from scratch in pure safe Rust with **no third-party dependencies**, including normal, build, development and target-specific dependencies. Cryptographic primitives, protocol handling and storage logic belong to Olivine's own implementation. Rust's standard library, toolchain and supported operating-system services remain the platform foundation; unsafe code, vendored substitutes, C/C++ libraries and FFI wrappers are excluded.

Published specifications, independent test vectors and reference implementations may guide compatibility and verification without becoming code dependencies. Olivine implements [cryptographic primitives](Documentation/Primitives.md), including BCH Schnorr/secp256k1, HD derivation, CashAddr and encrypted custody foundations. The library also provides [library credential/authentication/receive authority](Documentation/Authority.md), [authorized reads/retained synchronization](Documentation/ReadsAndSync.md), canonical stored authority records and [durable unsubmitted preparation/submission intent/cancellation and internal signing](Documentation/Payments.md), bounded contextual headers/work/branch storage, an [owner wallet core](Documentation/Wallet.md), [offline transaction/digest/fee/change planning](Documentation/Transactions.md), [complete-block body/token/CTOR/Merkle integrity](Documentation/Blocks.md), [bounded one-block acquisition](Documentation/BlockDownload.md), [durable offline scan/history/undo](Documentation/Scanning.md), [contextual header acquisition](Documentation/HeaderDownload.md) and [durable synchronization/freshness](Documentation/Synchronization.md).

## Agent runtime specification

The [independent agent runtime specification](Documentation/AgentRuntime.md) defines a new-wallet BCH receive/pay profile, with [chain inputs](Documentation/ChainProfile.md), [encrypted custody and recovery](Documentation/WalletFormat.md), [local CLI/MCP contracts](Documentation/LocalProtocol.md) and a [pinned reference inventory](Documentation/References/README.md). The Rust library implements cryptography, bounded checkpoint-relative work/branch storage, locked receive-wallet creation/recovery/allocation, offline generated-transaction bytes/planning, complete-block body integrity, bounded block/header transport, durable scan/history/undo and explicit synchronization with checked clock/freshness under compatible snapshot schemas 2/3 with a separate prewatched change range and compatible recovery1/2 and policy-preserving recovery3. The [foreground runtime](Documentation/Runtime.md) owns descriptor authentication, durable unsubmitted prepare/submit/cancel dispatch, internal signing, finite ordinary same-byte peer handoff, exact confirmed/conflicted accounting, populated prior Undo checkpoints and conservative support-loss restoration, reserved owner scheduling, guarded writes and retained public acquisition. Passive maintenance reconciles known admitted payments without changing their watch scope or requiring their former grant. Its explicit runtime serve/owner/agent commands provide scoped wallet reads, owner controls/metadata, all twelve agent methods and nine existing non-secret owner effects alongside the unchanged headers/replay modes. The ordinary owner CLI contract has twenty-six methods, including the [allocation frontier read](Documentation/Runtime.md#owner-allocation-frontiers), unretained encrypted recovery export, vault-passphrase rotation and [one-block recovery discovery](Documentation/Runtime.md#owner-recovery-discovery), and adds enrollment/rotation only with the explicit protected output pair; owner prepare/submit remain excluded. Owner policy selection/enforcement, exact owner approval/rejection and Required signing/ordinary handoff are implemented. Approval records and immutable Attempt captures survive intact restart/rekey without restoring live permission. Consumed owner extra relay uses the existing foreground owner protocol and preserves ordinary allowance and history. Complete-history enablement supports already-complete authenticated Snapshot inputs; a recognized-restore producer remains unavailable. Protected enrollment/rotation writes exactly 32 raw integration MAC-key bytes to a new private file and emits keyless written/consumed metadata; the agent environment grammar does not load that file automatically. Explicit fresh initialization uses protected raw FIFO input, returns a locked new store and emits only a fixed initialized acknowledgment after releasing its writer. Separate [offline encrypted-package recovery](Documentation/Runtime.md#explicit-offline-package-recovery) reads a length-framed pair of protected raw phrases and a bounded regular encrypted file, calls the existing recovery creator once, and drops all inputs and its locked writer before a fixed recovered acknowledgment or generic failure. It creates only a new restricted store; package recovery cannot reconstruct missing authority history, complete lost frontiers or revoke another same-seed store. Owner encrypted export keeps its package inside the held private directory and returns only a typed public receipt under current owner/source and healthy-time guards. Vault-passphrase rotation reuses the SDK and protected FIFO, preserves identity/sessions, and returns pinned Unlocked status under exact postcommit source/latest-time guards; a lost acknowledgment can follow a durable new epoch. The separate [explicit owner inspection contract](Documentation/Runtime.md#explicit-owner-identity-inspection) authenticates the selected checked bootstrap key holder's reported status without prior identity pins, including after lost unlock acknowledgment; its fixed GetOwnerStatus cannot become another request or a readiness permit. Local foreground runs verified the inspection and restart workflow on both profiles with disposable fixtures. The [stdio MCP bridge](Documentation/Runtime.md#mcp-stdio-bridge) exposes the same twelve scoped agent methods through the existing foreground authority. Independent-host and selected deployment qualification remain pending. Store and peer selection are explicit.

## Read-only contextual header replay

Validate an authenticated checkpoint context and its descendants without a peer connection or changing source files:

```sh
cargo run --locked --offline -- verify-headers \
  --profile mainnet \
  --context tests/fixtures/mainnet-970882-970892.headers.hex \
  --headers tests/fixtures/mainnet-970893-970900.hex
```

Use `--profile chipnet` with its corresponding context/descendant fixtures. `--context` requires exactly eleven hexadecimal headers, oldest first. `--headers` accepts one hexadecimal header per line by default; `--format raw` selects consecutive 80-byte headers. `--format olivhdr1` verifies an existing mainnet OLIVHDR1 snapshot's network, original checkpoint, complete length and checksum before reporting contextual replay success. It creates no companion lock, rewrites no data and does not convert or mark the file as a new contextual store. Wrong/missing context, invalid headers and malformed inputs fail without reporting a valid prefix as success.

Replay checks the pinned profile's required difficulty, PoW, signed version, linkage, preceding median time and supported rule interval. It is deterministic and does not reapply today's wall clock to historical headers. The library's separate `Validator::admit_batch` requires an explicit healthy clock for the two-hour future-time admission limit; unavailable clocks and temporarily future headers have distinct typed errors. Both library batch modes leave state unchanged when any header fails. See [ChainProfile](Documentation/ChainProfile.md) for exact checkpoints, ASERT inputs and upper activation cutoffs.

This is a linear validator, not chainwork/fork selection or full-block consensus validation. The network downloader below continues its declared-target-only contract; it does not silently adopt contextual validation or the chipnet network profile from this separate read-only command.

## Build and run

Use a stable Rust toolchain with Cargo. The executable currently targets Unix systems, using `/dev/urandom` for its connection nonce:

```sh
cargo build --locked
cargo run --locked -- --help
```

Supply a peer endpoint, checkpoint height, and the checkpoint's usual displayed 64-character block hash:

```sh
cargo run --locked -- \
  --peer YOUR_TRUSTED_PEER:8333 \
  --checkpoint-height YOUR_CHECKPOINT_HEIGHT \
  --checkpoint-hash YOUR_CHECKPOINT_HASH
```

These are placeholders. Select and verify the peer and checkpoint before making a live connection. There is no default peer, DNS seed discovery, automatic checkpoint, wallet, or transaction relay. Use `[IPv6_ADDRESS]:8333` for an IPv6 endpoint. Starting from height H with N returned headers reports height H+N.

`--timeout-seconds` accepts 1–3,600 seconds and defaults to 30. Connection attempts share one deadline after OS name resolution; the handshake and first download each have their own deadline. Partial frames and unrelated messages do not reset a deadline. All incoming messages are limited to 2 MiB before payload allocation. Errors exit with a nonzero status.

## Save and resume

Add `--headers-file PATH` to save progress. The parent directory must already exist. Run the same command again with the same original checkpoint height/hash and file path; Olivine validates the saved file before connecting and requests headers from its saved tip. Without a mode flag, each invocation downloads only one batch. Without a file option, that one-batch download remains in memory.

The file records the network, original checkpoint, and linked headers, with a checksum covering the complete snapshot. Every stored header is also checked for proof of work when the file is opened and before existing progress is copied into a replacement snapshot. A mismatched checkpoint, malformed file, failed checksum, broken link or invalid proof of work stops before any network connection or replacement of existing progress. A divergent response, invalid-work batch or interrupted download leaves saved progress unchanged; a valid prefix of a rejected batch is not saved.

Updates write a complete sibling temporary snapshot, sync it, rename it over the data file, and sync the parent directory before reporting stored progress. An empty response does not rewrite the file. After an interrupted write, the previous or newly committed snapshot is the source of truth; unrelated temporary files are ignored. If the final directory sync fails after replacement, Olivine reports uncertain durability and stops; restart to validate the file on disk.

A companion `PATH.lock` file prevents concurrent writers. It remains on disk; its operating-system lock is released when the process exits. Do not delete it while a client may be using the store. The data path must be a regular file rather than a symbolic link.

The initial storage format is `OLIVHDR1` (8 bytes), BCH mainnet magic (4), original checkpoint height (little-endian u32), checkpoint hash (32 wire-order bytes), header count (little-endian u64), raw 80-byte headers, then a 32-byte double-SHA256 checksum of all preceding bytes. Current height and hash are derived from the validated headers. The format is unchanged: existing valid files remain readable, while an older file containing headers with invalid proof of work is rejected unchanged. Snapshot replacement favors simple recovery; its write cost will need reassessment for large multi-batch historical downloads.

## Catch up and watch

Add `--sync` and `--headers-file PATH` to catch up and exit. The client reuses one peer connection, saves each valid batch before advancing its locator, and continues until the peer returns no headers. A short nonempty batch does not end catch-up. The peer's advertised height is informational; an empty response means caught up with that peer at that moment.

Use `--watch` instead of `--sync` to catch up and keep polling. The default interval is 30 seconds; `--poll-seconds` accepts 1–3,600 seconds with `--watch`. For example, after replacing the placeholders:

```sh
cargo run --locked -- \
  --peer YOUR_TRUSTED_PEER:8333 \
  --checkpoint-height YOUR_CHECKPOINT_HEIGHT \
  --checkpoint-hash YOUR_CHECKPOINT_HASH \
  --headers-file /path/to/headers.dat \
  --watch --poll-seconds 30
```

`--sync` and `--watch` are mutually exclusive and both require a headers file. The client reports each saved batch's height/hash and reports when it catches up. Quiet polls do not repeat progress messages. Stop watching with Ctrl-C, then run the same command to resume. Keep using the original checkpoint rather than replacing it with the saved tip.

Each headers request receives a fresh response deadline. While waiting to poll, the client handles peer pings and finishes any started message under the normal network timeout before issuing its next request. A slow partial frame can therefore delay a poll by up to that timeout; it cannot reset the timeout indefinitely or be discarded between requests on a healthy connection.

## Reconnect after transport failures

`--sync` and `--watch` share a budget of three retries per invocation, after backoff delays of 1, 2 and 4 seconds. The initial connection plus three retries permits at most four connection attempts. Saving headers or catching up does not reset the budget, so a repeatedly disconnecting peer cannot keep the run retrying indefinitely. Normal network timeouts still apply to each attempt in addition to backoff delays. One-batch mode remains fail-fast.

Retries use the same configured endpoint, perform a new handshake and resume from the last durably saved height/hash. The file remains locked during backoff and reconnect. A partially received batch is discarded with the failed connection, and the next request starts from committed progress. Hostnames are resolved normally on each connection attempt; there is no seed discovery or automatic endpoint substitution.

Recognized connection refusals, disconnects, timeouts and other transport failures are retryable. A completely received malformed message, wrong network, checksum failure, invalid proof of work, divergent chain, local setup failure or storage failure is not. Unknown errors also stop rather than being retried blindly. After the retry budget is exhausted, the client exits with an error and leaves committed progress available for a later run.

## Verify

```sh
cargo fmt --check
cargo build --locked --offline
cargo test --locked --offline
cargo clippy --locked --offline --all-targets -- -D warnings
```

Build the debug executable before running tests, including library-only tests. The executable composition tests require the single `target/debug/olivine` binary beside the test executable's `deps` directory and do not search for another binary or invoke Cargo themselves. Rebuild it after executable changes.

Tests use fixed protocol/storage fixtures, real mined BCH header sequences and local scripted TCP peers. They do not contact a public peer. [Primitive checks](Documentation/Primitives.md#independent-conformance-data) use published and independent expected answers with streaming/padding/parameter boundaries. [Contextual tests](Documentation/ChainProfile.md#implemented-linear-validator-api) exercise exact ASERT targets, both pinned profiles, rejection/admission boundaries and read-only replay. Existing client tests cover framing, linkage, PoW, file integrity, restart/resume, automatic catch-up, idle ping handling, polling, bounded reconnection and preservation of saved progress on failed downloads. They do not establish complete independent BCH consensus validation or prove physical power-loss durability.

## Protocol references and dependencies

The wire implementation follows the [BCH network message reference](https://documentation.cash/protocol/network/messages.html) and [Bitcoin Cash Node](https://github.com/bitcoin-cash-node/bitcoin-cash-node), including its mainnet message magic and protocol version. The deprecated transaction-count field in each `headers` entry is decoded and ignored, as in BCHN.

Olivine is provided under the [MIT license](LICENSE), copyright 2026 Coda Beatrix. Its SHA-256 implementation follows [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4). There are no third-party Cargo dependencies; see [third-party notices](THIRD_PARTY_NOTICES.md). Cargo registry publication is disabled.

The [local wire library](Documentation/LocalWire.md) and [endpoint/client boundaries](Documentation/LocalBoundaries.md) provide framing/codecs, writer-leased listeners and checked client credential/input/proof primitives. The [foreground runtime and scoped CLI](Documentation/Runtime.md) use them with actual descriptor ownership and current handoff checks. Protected owner enrollment/rotation uses the explicit writer-free raw32 output path and keyless metadata. The separate explicit initialize and recover commands create only new locked stores through their existing owner constructors; ordinary RPC clients remain writer-free. Recovery uses a distinct two-phrase FIFO frame, preserves the encrypted input and existing targets, and does not start a service, unlock for metadata or repair partial publication. Explicit `runtime inspect-owner --profile mainnet|chipnet --state-dir DIR` authenticates a reported complete identity pair, including when unlock loses its acknowledgment at CLI stdout. Later ordinary controls still require explicit pins and fresh authentication. With the wallet unlocked, an authenticated owner can use the explicit pins to read the retained receive and change allocation frontiers and their discovery flag. The authenticated owner can also request [one-block recovery discovery](Documentation/Runtime.md#owner-recovery-discovery). Complete-history restoration requires separate evidence. The owner export contract uses protected FIFO input and a create-only encrypted package in the held private root, with metadata-only receipt delivery. The [stdio MCP bridge](Documentation/Runtime.md#mcp-stdio-bridge) uses the same foreground authority. Independent-host and deployment qualification remain pending.
