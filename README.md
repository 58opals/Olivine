# Olivine

**Self-custodial Bitcoin Cash for people and local applications.**

A local MCP wallet runtime built in safe Rust, with zero third-party Cargo dependencies and owner-controlled payment modes.

On macOS, open `Olivine.app` or run `olivine setup wallet` to choose, create or pair a wallet in the local browser interface. On Linux, run `olivine setup onboard --directory "$HOME/olivine-wallet"` for guided setup and a read-and-receive MCP grant. New ordinary wallets start in **Owner Approval**.

For a fresh wallet that one named client can spend from, explicitly choose `olivine setup dedicated` with a new wallet directory and protected input. A dedicated payment wallet starts in **Yolo Mode** (`autonomous`). Its payment grant covers the full eligible BCH balance, including later receipts, without per-payment approval from Olivine. Existing wallets keep their stored payment policy. [Dedicated payment setup](Documentation/Install.md#provision-a-dedicated-payment-wallet) · [Product contract](Documentation/Product.md)

With a configured peer, an unlocked wallet monitors incoming BCH. Follow a receive request in Terminal with `olivine setup receipts --follow` or through the MCP `list_incoming_payments` tool. Both views report the observed output, confirmation and peer status. [Follow incoming payments](Documentation/MCP.md#follow-incoming-payments)

## Install Olivine MCP on macOS

Follow [Install from the repository URL](Documentation/Install.md#install-from-the-repository-url) to identify a compatible MCP artifact and its trusted release information. For a trusted, locally supplied Apple silicon build, use the [verified local executable procedure](Documentation/Install.md#use-a-verified-local-macos-executable). For a preview archive, [use the managed installation and guided setup](Documentation/Install.md#install-and-connect-to-a-local-host) to create or unlock the wallet privately in Terminal and get the connection instructions for your local MCP host.

Guided setup defaults to `~/Library/Application Support/Olivine/wallets/default`. Run `olivine setup paths` with your installed executable to inspect the locations. Use `~/Documents/Olivine/` for explicitly saved encrypted recovery copies and reports. Live wallet state stays in Application Support. Existing custom paths remain supported.

## Build from source

Use Rust and Cargo 1.99.1, edition 2024.

```sh
cargo build --locked --offline
./target/debug/olivine --help
./target/debug/olivine runtime --help
```

Native Apple silicon with local APFS is the first operating profile. The [manual owner walkthrough](Documentation/Install.md#owner-walkthrough) exercises the wallet lifecycle and final-checkpoint recovery. The [foreground runtime walkthrough](Documentation/Runtime.md#run-the-wallet-on-macos) covers an advanced layout. See the [runtime specification](Documentation/AgentRuntime.md#platform-and-build-profile) for platform requirements and qualification limits.

## Try the Linux development build

The Linux target is x86-64 Ubuntu 24.04 LTS with a local ext4 filesystem. Build from the source checkout with Rust and Cargo 1.99.1, or use the path printed after [installing a verified Linux executable](Documentation/Install.md#install-a-verified-linux-executable). Keep the executable at the same path while the MCP launcher uses it. Independent-host qualification is pending. [Platform requirements](Documentation/AgentRuntime.md#platform-and-build-profile)

```sh
cargo build --release --locked --offline
OLIVINE="$PWD/target/release/olivine"
```

With a verified archive installation, set `OLIVINE` to the printed path. Then run the guided setup.

```sh
wallet_dir="$HOME/olivine-trial"
"$OLIVINE" setup onboard --directory "$wallet_dir"
```

Start in your own interactive terminal with a fresh directory under an existing local parent. Choose whether to connect to public BCH Mainnet or set up offline, then enter and confirm the wallet passphrase at the hidden prompts. Connected setup selects a peer and reports verified block coverage as it becomes available. Guided setup keeps Owner Approval and prints the executable and arguments for wallet reads and receive requests. Repeat the same command to reopen the wallet with its saved network choice.

In an MCP host that can start processes under the same Linux account, select **STDIO** and register the printed executable and arguments as separate values. Leave the environment fields empty. Ask the client to list wallets and accounts and compare both IDs with the onboarding output. Run the following command to stop the trial wallet. [MCP connection checks](Documentation/MCP.md#register-a-local-mcp-host)

```sh
"$OLIVINE" setup stop --directory "$wallet_dir"
```

To run an existing trial wallet in the foreground, use `"$OLIVINE" setup serve --directory "$wallet_dir" --peer 127.0.0.1:0` after stopping it. In a second terminal, run the onboarding command with the same directory to unlock the wallet and reuse the launcher. The zero port keeps this trial offline.

## Implementation principles

Olivine implements its wallet, protocol, storage and package logic in safe Rust with **no third-party Cargo dependencies** in normal, build, development or target-specific configurations. Olivine reads and checks guided setup passphrases in Rust. To protect and restore the terminal, macOS uses `/bin/zsh`, its system module and `/bin/stty`. Linux uses GNU `/usr/bin/env` with signal control options, `/usr/bin/stty` and `/proc/self/status`. Protected pipe and FIFO commands do not use these terminal helpers. The macOS installer uses `/usr/bin/xattr` to check archive quarantine metadata. The implementation excludes unsafe Rust, vendored substitutes, C/C++ libraries and FFI wrappers. The packaged macOS executable needs no user-installed runtime or package manager. Optional HTTPS synchronization and Chipnet transaction submission use the built-in TLS client on supported Linux trust profiles. [macOS tools and installation](Documentation/Install.md#install-and-connect-to-a-local-host) · [HTTPS transport requirements](Documentation/Synchronization.md#https-reader-requirements)

Published specifications, independent test vectors and reference implementations may guide compatibility and verification without becoming code dependencies. Olivine implements [cryptographic primitives](Documentation/Primitives.md), including BCH Schnorr/secp256k1, HD derivation, CashAddr and encrypted custody foundations. The library also provides [library credential/authentication/receive authority](Documentation/Authority.md), [authorized reads/retained synchronization](Documentation/ReadsAndSync.md), canonical stored authority records and [durable unsubmitted preparation/submission intent/cancellation and internal signing](Documentation/Payments.md), bounded contextual headers/work/branch storage, an [owner wallet core](Documentation/Wallet.md), [offline transaction/digest/fee/change planning](Documentation/Transactions.md), [complete-block body/token/CTOR/Merkle integrity](Documentation/Blocks.md), [bounded one-block acquisition](Documentation/BlockDownload.md), [durable offline scan/history/undo](Documentation/Scanning.md), [contextual header acquisition](Documentation/HeaderDownload.md) and [durable synchronization/freshness](Documentation/Synchronization.md).

## Agent runtime specification

One local authority owns wallet keys and encrypted state. The [runtime specification](Documentation/AgentRuntime.md) defines the dedicated-wallet profile. The [chain profile](Documentation/ChainProfile.md) defines checkpoint-relative validation, branch selection and the limits of peer-based synchronization. The [payment contract](Documentation/Payments.md) defines exact approval, retained operation state and when a payment is confirmed.

The separate [local historical chain reader](Documentation/WatchOnly.md) verifies bounded checkpoint-inclusive history for registered public scripts over an inherited pipe session. It exposes coherent historical balance, history and UTXO observations without opening wallet custody.

Snapshot schema 4 separates the requested receive watch range from the allocation frontier and can retain a separate change watch range. Allocating a receive address within established scan coverage preserves accounting, undo records, payment reservations and the original freshness evidence. Expanding the range requires a scan from the original wallet birthday. Recovery schema 4 preserves requested watch scope and policy, while the restored wallet must establish its own coverage and freshness. Earlier supported snapshots and recovery packages remain readable. See the [wallet format](Documentation/WalletFormat.md) and [synchronization contract](Documentation/Synchronization.md).

## Read-only contextual header replay

Validate an authenticated checkpoint context and its descendants without a peer connection or changing source files:

```sh
cargo run --locked --offline -- verify-headers \
  --profile mainnet \
  --headers tests/fixtures/mainnet-970893-970900.hex
```

Omit `--context` to use the selected profile's bundled checkpoint context. Use `--profile chipnet` with Chipnet descendants. An explicit `--context` file must contain exactly eleven hexadecimal headers, oldest first. `--headers` accepts one hexadecimal header per line by default. Select `--format raw` for consecutive 80-byte headers. `--format olivhdr1` verifies an existing mainnet OLIVHDR1 snapshot's network, original checkpoint, complete length and checksum before reporting contextual replay success. It creates no companion lock, rewrites no data and does not convert or mark the file as a new contextual store. Incorrect explicit context, invalid headers and malformed inputs fail without reporting a valid prefix as success.

Replay checks the pinned profile's required difficulty, PoW, signed version, linkage, preceding median time and supported rule interval. It is deterministic and does not reapply today's wall clock to historical headers. The library's separate `Validator::admit_batch` requires an explicit healthy clock for the two-hour future-time admission limit; unavailable clocks and temporarily future headers have distinct typed errors. Both library batch modes leave state unchanged when any header fails. See [ChainProfile](Documentation/ChainProfile.md) for exact checkpoints, ASERT inputs and upper activation cutoffs.

Replay validates one linear header sequence offline. The foreground wallet runtime uses the separate contextual branch store and [synchronization contract](Documentation/Synchronization.md).

## Legacy mainnet headers client

The standalone headers client connects to one explicitly selected trusted mainnet peer from a supplied checkpoint. It completes `version`/`verack`, downloads batches of up to 2,000 headers, and checks network magic, framing, checksums, canonical length encodings, linkage and proof of work against each declared target. The peer supplies required difficulty, timestamps and chain selection for this mode. A batch that does not extend the checkpoint or saved tip is refused.

The proof-of-work check rejects zero, negative, overflowing and above-limit compact `nBits` targets. It requires the header's double-SHA256 hash to be no greater than that target and uses the exact mainnet limit, `00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff`.

Supply a peer endpoint, checkpoint height, and the checkpoint's usual displayed 64-character block hash:

```sh
cargo run --locked -- \
  --peer YOUR_TRUSTED_PEER:8333 \
  --checkpoint-height YOUR_CHECKPOINT_HEIGHT \
  --checkpoint-hash YOUR_CHECKPOINT_HASH
```

Replace the placeholders with a verified peer and checkpoint before connecting. The client has no DNS seed discovery. Use `[IPv6_ADDRESS]:8333` for an IPv6 endpoint. Starting from height H with N returned headers reports height H+N.

`--timeout-seconds` accepts 1–3,600 seconds and defaults to 30. Connection attempts share one deadline after OS name resolution; the handshake and first download each have their own deadline. Partial frames and unrelated messages do not reset a deadline. All incoming messages are limited to 2 MiB before payload allocation. Errors exit with a nonzero status.

### Save and resume

Add `--headers-file PATH` to save progress. The parent directory must already exist. Run the same command again with the same original checkpoint height/hash and file path; Olivine validates the saved file before connecting and requests headers from its saved tip. Without a mode flag, each invocation downloads only one batch. Without a file option, that one-batch download remains in memory.

The file records the network, original checkpoint, and linked headers, with a checksum covering the complete snapshot. Every stored header is also checked for proof of work when the file is opened and before existing progress is copied into a replacement snapshot. A mismatched checkpoint, malformed file, failed checksum, broken link or invalid proof of work stops before any network connection or replacement of existing progress. A divergent response, invalid-work batch or interrupted download leaves saved progress unchanged; a valid prefix of a rejected batch is not saved.

Updates write a complete sibling temporary snapshot, sync it, rename it over the data file, and sync the parent directory before reporting stored progress. An empty response does not rewrite the file. After an interrupted write, the previous or newly committed snapshot is the source of truth; unrelated temporary files are ignored. If the final directory sync fails after replacement, Olivine reports uncertain durability and stops; restart to validate the file on disk.

A companion `PATH.lock` file prevents concurrent writers. It remains on disk; its operating-system lock is released when the process exits. Do not delete it while a client may be using the store. The data path must be a regular file rather than a symbolic link.

The initial storage format is `OLIVHDR1` (8 bytes), BCH mainnet magic (4), original checkpoint height (little-endian u32), checkpoint hash (32 wire-order bytes), header count (little-endian u64), raw 80-byte headers, then a 32-byte double-SHA256 checksum of all preceding bytes. Current height and hash are derived from the validated headers. The format is unchanged: existing valid files remain readable, while an older file containing headers with invalid proof of work is rejected unchanged. Snapshot replacement favors simple recovery; its write cost will need reassessment for large multi-batch historical downloads.

### Catch up and watch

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

### Reconnect after transport failures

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

Olivine is provided under the [MIT license](LICENSE), copyright 2026 Coda Beatrix. Its SHA-256 implementation follows [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Cargo registry publication is disabled. See the [third-party notices](THIRD_PARTY_NOTICES.md) and [pinned reference inventory](Documentation/References/README.md).
