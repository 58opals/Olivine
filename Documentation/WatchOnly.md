# Local historical chain reader

`olivine watch-only` serves one versioned read session on the stdin and stdout pipes inherited from its launching client. Launch it with a pinned executable, an explicit numeric loopback peer, an absolute regular file containing the profile's eleven hex context headers, and an absolute empty owner-private directory with mode 0700 for block scratch.

```text
olivine watch-only --profile chipnet --peer 127.0.0.1:PORT --context ABSOLUTE_FILE --spool ABSOLUTE_DIRECTORY
```

The pipe descriptors are the local access capability. The launcher controls who receives them and must keep stdout separate from diagnostics. Use a dedicated child and directory for each session. The child listens on no local socket and accesses no wallet vault, key, grant, journal or payment authority. Watched scripts are public chain identifiers that disclose activity. Keep them and reply bytes inside the trusted client and child, including when collecting diagnostics.

## Coverage and state

Register one to 64 canonical P2PKH locking scripts and the exact supported checkpoint height. Mainnet starts at 970892 and Chipnet at 325627. The reader canonicalizes the set by sorting and deduplicating. Repeating the same set retains its current outcome. Changing the set invalidates coverage and requires refresh. Starting before the checkpoint, other script forms, and unsupported acquisition capacity return `unsupported`.

Refresh uses the [contextual header graph](ChainProfile.md), admitted peer connection, verified complete block acquisition, and the canonical selected-chain scanner. Its checkpoint-inclusive view covers only the registered scripts and verified selected path through the reported tip. The balance sums watched unspent native satoshis and includes immature coinbase value. `immatureSatoshis` is a subset of the total. History credits and debits are gross observed watched flows over the interval. Outputs created before the checkpoint are outside that coverage. A UTXO carries the underlying watched script and whether the serialized output bears a token. Token metadata and token/NFT operations require a separate contract.

Refresh stages accounting and publishes one coherent view only when every selected body in scope has been verified and applied. Reorganization rewinds detached effects and applies the winning branch before a view becomes available. Verified headers and the acquisition cursor can remain in memory after an interrupted body response. A failed refresh exposes no prefix or previous balance. The client can explicitly refresh again. Completed views remain `stale` because this bounded single-peer profile establishes historical coverage without a current network tip or spending proof.

Without a store argument the service keeps registration, verified headers and accounting in child memory. A new volatile session requires registration and refresh. This mode retains its 32 selected-descendant, 64 graph-descendant and 512 retained-record limits.

## Durable lifecycle

Pass `--create-store ABSOLUTE_DIRECTORY` on explicit initialization or `--store ABSOLUTE_DIRECTORY` on reopen. The directory must already exist and be owner-private with mode 0700. Creation requires an empty directory. Both modes need a separate, disjoint and initially empty `--spool` directory. After abrupt termination, supply a fresh empty spool if the previous scratch directory has any residual entries. The durable directory remains the same. Use one writer per durable directory. A different explicit loopback endpoint can be used on reopen.

The v1 store holds a stable private lock, an append-only log of registered scopes, contextually admitted header batches and verified complete body batches, and a small atomic head. The head binds the format, chain profile and exact checkpoint context, the committed log extent and record digest, and the original root, lock and log device and inode. A filesystem copy cannot open as the original store. The process checks ownership, private permissions and held/named identity and refuses an ambiguous writer or namespace. A missing or partially initialized store requires explicit operator handling. An incompatible, corrupt or uncertain store never becomes a new empty scope.

Each commit syncs new log data before publishing the synced replacement head and syncing its directory. Reopen verifies the committed record chain, replays contextual headers and reparses and applies committed bodies with the same scanner used during acquisition. It discards only a checked uncommitted suffix or known staging leaf. A failure after publication with uncertain directory durability withholds accounting until reopen verifies the observed committed state. The store is a rebuildable historical cache, and the defined checks cover file and process interruption under its owner-private operating contract.

Every new child initially withholds accounting. Register the exact canonical persisted scope to authorize its recovered view. A fully committed view returns immediately from that registration without peer acquisition. A pending durable prefix returns incomplete and the next refresh resumes after its last committed body. Only an explicit additive scope change starts a backfill from the checkpoint. A removal or unrelated replacement returns unsupported without adopting it. A scope expansion is durably incomplete until its full backfill has completed.

Newly admitted headers and any corresponding rewind publish as a pending transition before fetching bodies. Interrupted acquisition returns unavailable during that session. On reopen the service exposes either the last ready committed view after matching registration or incomplete progress when a newer pending transition committed. A verified in-flight body batch can be replayed after interruption. A completed replacement publishes one coherent historical view. The service retains undo back to the inclusive checkpoint and refuses an acquisition that cannot join the supported graph. There is no automatic pruning or reset.

## Durable limits

The durable profile supports up to 2,048 selected descendants and 4,096 total graph descendants from the profile checkpoint, subject to 8,192 retained scan records, 128 MiB of committed log and 16,384 log records. A refresh can acquire up to 64 bodies and publishes batches of up to 16. Each refresh has at most eight header exchanges, a 16 MiB inbound budget and a 15-second acquisition deadline on one admitted connection. Individual bodies are bounded to 1 MiB and 16,384 parsed records. The head selects only committed bytes, and one bounded in-flight record can occupy the uncommitted suffix. Local filesystem latency can delay an I/O call past the acquisition deadline.

A bounded refresh with more bodies still needed returns incomplete. File, graph, accounting and wire limits are explicit refusal boundaries. Version 1 returns unsupported when a complete reply exceeds the frame limit or the JSON limit of 1,024 entries per array. Version 2 can page a complete durable view across those wire limits. The supported interval starts at the declared checkpoint, and all complete views remain stale historical observations. Mempool, subscriptions, earlier history, separate raw transaction or inclusion-proof queries, RPA and Cash Code, token metadata, and relay are outside this profile.

## Framed protocol version 1

A frame is a four-byte unsigned big-endian byte count followed by that many UTF-8 JSON bytes. Requests are bounded to 4,096 bytes and replies to 262,144 bytes. Send one request and consume its response before sending the next. The child exits on an invalid length, a truncated frame or input EOF. Well-framed invalid JSON returns `invalid`, with ID zero if a request ID cannot be read. The client must bound its pipe IO and reap its child on timeout or cancellation during an exchange.

Every request has numeric `version` 1, a nonzero unsigned 32-bit `id` and a `method`. `register` also takes unsigned `fromHeight` and `scripts`, an array of lowercase hex strings. `refresh`, `snapshot` and `shutdown` accept the three envelope fields alone. A well-formed unimplemented method returns `unsupported`.

Every reply carries `version`, `id`, `state`, `network` and `checkpoint`. Network is `mainnet` or `chipnet`. Chain points use unsigned `height` and lowercase displayed `hash`. States are `incomplete`, `stale`, `unavailable`, `unsupported`, `uncertain`, `invalid` and `stopped`. Only `stale` includes a `view`. `incomplete` represents absent registration or coverage. `unavailable` includes failed peer acquisition, while `uncertain` includes scratch integrity and local validation failures. `shutdown` returns `stopped` and exits.

The `view` contains `tip`, the exact canonical `scripts`, unsigned `satoshis` and `immatureSatoshis`, and two arrays. `history` rows have displayed `transactionID`, `height`, `receivedSatoshis` and `spentSatoshis`. `utxos` rows have displayed `transactionID`, unsigned `index`, `satoshis`, underlying `script`, `height`, boolean `coinbase` and boolean `tokenBearing`. There is no spend-ready view. Clients must carry coverage and freshness through any display projection.

## Framed protocol version 2

Send `version: 2` to opt in. Framing, request limits, scope, and ordinary replies follow version 1, with the recognized request version echoed in the reply. When a complete durable reply exceeds a wire limit, `register`, `refresh`, and `snapshot` can return state `page` with a `page` object in place of the top-level `view`. Volatile sessions keep their existing coverage and refusal behavior.

The first page includes `generation` as 32 lowercase hexadecimal characters, `offset` zero, `historyCount`, `utxoCount`, and a `view` carrying the same tip, scripts and totals on every page. Each page carries up to 128 rows in the original view order, with all history rows before the UTXOs. The counts describe the complete view. Send `method: "page"` with the same `generation` and each successive `offset` of 128, 256, and so on until both arrays are complete. A page request also includes the ordinary `version` and `id` fields.

The generation belongs to one child. Registration and refresh invalidate the prior generation, including when they leave the scope and tip unchanged. A wrong generation or offset returns `invalid` without accounting. The client must check the envelope, exact page sequence, counts, and repeated metadata, then expose one complete stale view. Discard all assembled rows if any page fails.

## Regression checks

Run from the Olivine checkout. Build the executable first so the integration test exercises the current binary.

```sh
cargo build --locked --offline
cargo test --locked --offline --test watch_only
```

The test launches the real executable over its framed pipes and serves the [existing Chipnet reorganization fixture](../tests/fixtures/README.md#isolated-chipnet-reorg-fixture) through an owned loopback peer. The [fixture manifest](../tests/fixtures/chipnet-reorg-m2d3-v1.json) records the two archived common bodies and the three locally mined fork bodies. Fixed public script, block and transaction facts supply the accounting expectations independently of the watch service. The expanded registration also watches an independently decoded 589,820-satoshi outpoint in the archived checkpoint body, which proves that the history floor is inclusive. The tests cover the historical view, winning-fork replacement, interrupted acquisition and retry, restart and explicit replay, and refusal at the framed protocol boundary.

The durable process cases use the [maturity and late-fork corpus](../tests/fixtures/README.md#isolated-chipnet-payment-support-loss-fixture) and the [105-body density extension](../tests/fixtures/chipnet-watch-density-v2.json). The latter adds 600 public watched outputs to one locally mined, contextually admitted block and checks exact outpoints and amounts. The transaction history case checks ordered reconstruction of 1,025 distinct rows through a reorganization and offline reopen, along with version 1 refusal for the same view. Process tests exercise a terminated acquisition, restart without peer work for a ready view, pending-prefix continuation, rejected competing writer, losing-branch removal, and replay from the retained checkpoint. Store unit tests inject failures before head publication and after publication during directory synchronization.

```sh
cargo test --locked --offline --lib watch_only::store
```
