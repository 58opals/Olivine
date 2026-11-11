# Durable selected-peer synchronization

The trusted-owner `synchronization::synchronize` library API coordinates an existing `ChainStore`, unlocked `Wallet`, explicit peer, private spool directory and authority-owned `ClockMonitor`. It uses Olivine-owned safe Rust/std with zero third-party dependencies. Header publication precedes dependent wallet accounting, and a later invocation resumes coherent durable progress after a failure or ordinary reopen. The [retained synchronization library](ReadsAndSync.md) adds authenticated owner/integration admission, replay and detached operation control using this same engine. The executable also provides the [foreground authority and scoped clients](Runtime.md). [Preparation/submit/cancel, private signing, finite ordinary relay, confirmed/conflicted accounting, populated priors and liability restoration](Payments.md) are supported. Owner policy selection/enforcement and unsigned pending-approval intent are supported; exact owner approval/rejection and consumed extra relay are supported.

```mermaid
flowchart LR
    H[Acquire headers] --> C[Admit and publish ChainStore]
    C --> R[Reconcile wallet]
    R --> B[Acquire selected block]
    B --> P[Parse complete body]
    P --> W[Publish wallet scan]
    W --> V[Verify sources and live view]
```

The two stores have separate atomic publications. A header store may advance before a wallet failure; restart reconciles that durable selection before continuing. Neither a readable cached graph nor a stored current label establishes readiness.

## Bounded runner

`SyncLimits` has `max_header_batches:u32` (default 32, range 1–32), `max_blocks:u32` (default 32, range 0–1,024) and one nonzero total `timeout:Duration` (default 300 seconds). Each request receives at most the lesser of 30 seconds and remaining run time, with the existing [header](HeaderDownload.md) and [block](BlockDownload.md) frame/body/received-byte limits. These finite request counts and one absolute deadline bound each invocation. The standard library cannot forcibly interrupt a blocked OS call; deadline checks surround dependent work and the final checked projection.

A run retains at most one connection to its explicit peer and profile. Exclusive ownership moves from SyncRun to detached Work, then Completion, then back to the run only after framing, complete-body parsing, source/lifecycle checks and authoritative application succeed. Healthy sequential header and block requests reuse the admitted version/verack handshake. Each reused request starts a new bounded deadline and received-byte allowance; the first request includes its handshake in the original limits. Pings and partial frames never renew a request deadline. Finish, failure, stale work, lock/lifecycle loss or dropping the run retires the held session. A disconnect or malformed response discards incomplete work while preserving committed headers and scans; a later bounded invocation opens a new connection and resumes. There is no connection pool, discovery, prefetch or automatic same-request retry.

The runner validates limits, unlocked matching identities and current sources, samples healthy time, and publishes catching-up with prior live proof invalidated. Each header batch passes healthy-clock contextual admission and successful durable acknowledgment before wallet reconciliation. The header store retains a known-graph download cursor independently of work selection. Each response continues that actual branch even before it wins work; known-only cursor advancement is durably published, so run bounds/restart cannot repeat a known prefix forever. An identical nonempty tail is explicit no-progress failure. Empty at another branch tip is a peer-behind failure and cannot mint selected-tip evidence. An empty follow-up response records terminal peer evidence; it does not establish freshness by itself.

Bodies start at the unchanged inclusive birthday or next retained selected scan point. Each complete acquired payload passes the body parser before the existing encrypted whole-snapshot scan publication. Source/clock checks occur after network work and before dependent effects. Missing/corrupt bodies preserve accepted headers and prior wallet progress. Reaching a run header/block work budget with required work remaining returns an explicitly incomplete view; transport/body resource refusals return errors. Required history is never silently pruned. `SyncProgress` reports admitted-header/scanned-block counts, whether terminal empty was reached, and the checked owner view.

Network, protocol, body, storage, clock or support errors preserve prior committed progress, invalidate live evidence, best-effort publish noncurrent status and return the primary concrete error. A safety-status failure cannot conceal the primary failure. Publication uncertainty requires explicit reopen; there is no cross-file transaction, automatic destructive repair, birthday advancement or interpretation of absent data as zero funds.

At begin_sync without active payment work, legacy receive scope upgrades to snapshot 4. A wallet created with approval required retains snapshot 5 as its receive scope expands. An exhausted receive interval and an exhausted change interval each grow by at most 64 raw candidates within the 65,536 combined-watch budget, with receive refill considered first. Receive refill follows its allocated frontier reaching the watched end; change refill checks for a valid next BIP32 candidate. Range expansion and scan reset publish together; real inclusive replay follows from the original birthday. An active preparation keeps the exact ranges while same-scope synchronization remains available. A full watch budget prevents replenishment rather than synchronization of the existing admissible scope. The unlocked owner builds/reuses one bounded public-script set during work before the final observation handoff; final readiness guards perform no new BIP32 derivation.

## First-profile clock and freshness

The first profile trusts the operator-selected peer and supported OS account/clock. `runtime_clock::ClockMonitor::new(floor)` and `sample(floor)` use SystemTime and Instant to produce opaque accepted samples. Within one process, UTC and monotonic time cannot regress, UTC cannot fall below accepted or durable effect floors, and elapsed wall time must remain within five seconds of elapsed monotonic time. Exact boundaries are inclusive. Rejected samples never raise accepted highs; a corrected clock can be checked again against the original anchor. Across process startup the OS UTC trust assumption is explicit; persisted monotonic time or mandatory external time authentication is not invented.

A current view requires all of the following:

- Successful explicit empty follow-up headers evidence from the same selected peer after admitted batches, matching the unchanged selected point and established watch ranges.
- Complete inclusive scan and discovery, with supported selected-branch rules and coherent durable source identities.
- Healthy clock evidence, an observation age no greater than 60 seconds in both UTC and monotonic elapsed time, and selected-tip timestamp no older than 7,200 seconds or beyond the existing 7,200-second future-header bound.

The selected tip's actual branch median-time-past determines the existing rule-interval cutoff; a calendar timestamp alone does not change consensus support. The five-second drift tolerance permits no accepted-time or effect-watermark regression. Tip/observation ages are local profile eligibility rules, not proof of the global best chain or authentic UTC under an adversarial OS.

Capture the observation sample at the terminal empty headers response. Later body scans and publication do not renew it. A long successful scan can therefore end with expired peer evidence; another bounded invocation may obtain a fresh observation. Complete publication takes separate observation and current clock samples, preserving both the original evidence age and the greatest accepted effect time.

## State, queries and spending boundary

Snapshot schemas 2–5 use the existing `last_peer_observation` record `{tip, observed_utc}` and availability fields. The closed reader validates stored coherence, but live monotonic/clock proof is process-local and never serialized or restored. Legacy snapshot/recovery bytes remain supported; snapshots 4 and 5 and recovery 4 retain requested receive scope separately from allocation, extending the snapshot 3/recovery 2 change-range model. Reopen/unlock, failed or limited sync, watch expansion and changed offline accounting cannot inherit current from stored state. Covered allocations retain the original live proof sample. [WalletFormat](WalletFormat.md) owns exact encoding.

`Wallet::scan_view()` remains historical and conservative. `Wallet::sync_view(&ChainStore)` verifies both current durable sources, matching profile/selection and ephemeral proof before returning the same owner projection with availability, observation time, spend readiness and blocker. Reads never unlock, synchronize, repair or mutate authoritative state. Current evidence expires during later reads. Uncertain/replaced stores and mismatching selections cannot report current; known as-of amounts remain distinct from readiness.

A freshly Current coherent completion may settle positively known confirmed or conflicted payments through [Payments](Payments.md#confirmed-accounting-and-retained-support), independently of spend_ready and the original payment grant. Selected-path reconciliation restores lost support before any unsupported-next-rule return, without permitting unsupported body scanning or new time/spending authority. The runtime disarms/checkpoints an ineligible sender immediately after either controller next or accept, before another step/effect/output.

After normal accounting, retained relevant history points, including zero-valued spends, supply bounded historical body candidates. One process-local cursor resumes at their sorted successor/wrap and advances on actual dispatch, including failure; budget/probe refusal alone does not advance it. All eligible canonical payments are checked against one acquired body. Normal scanning and historical bodies share the configured body-request budget; all header probes share the configured header-batch budget and run deadline. Their defaults are32 bodies,32 header batches and300 seconds. Public scanned-block/admitted-header counters keep their original meanings.

Each evidence body follows a genuine terminal selected-tip response; the immediately preceding normal terminal may serve the first body. A new/nonterminal response returns to ordinary reconciliation/scanning. The original terminal receipt supplies UTC/monotonic freshness, never the body's later receipt. Historical work validates its retained expected-header purpose separately from the contiguous normal scan cursor. One body result is published and returned through the runtime source/time/disarm/checkpoint barrier before another body or effect. Later refetch failure retains earlier positive results and cannot free a liability.

```mermaid
flowchart LR
    P[Terminal selected-tip probe] --> B[One expected-header body]
    B --> W[Checked wallet publication]
    W --> G[Actor source/time/checkpoint barrier]
    G -->|remaining budget| P
```

Requested and explicit passive purposes use this same engine and cursor. An unbound direct trusted-owner call remains requested and retains explicit watch-refill behavior; passive work preserves the exact stored scope under snapshot schemas 2–5.

Spend readiness additionally requires intact authority history, enabled/unrestricted state, no supported spending gate and positive mature plain-BCH eligible value. A snapshot with an explicit change watch bound also requires a valid next change child inside the scanned watch range before any new preparation, even when the plan may need no change. The established scope may remain current with scan_complete=true while missing preparation coverage gives spend_ready=false/scanIncomplete; [Payments](Payments.md) owns admission, exhausted-window and replay semantics. Token-bearing and immature value remain visible but excluded. This projection conveys no grant, signature or relay authority; the payment engine must recheck its complete authorization and liability contract. A persistent authority owns synchronization; CLI clients and adapters must not open the wallet store themselves.

A successfully finished run may supply the authority with one private factual completion: its accepted start and original terminal selected-tip Sample. The retained controller exposes it only after requested/passive bookkeeping succeeds, then clears obsolete facts on next/accept/error. This does not change public progress fields or create permission by itself. The payment owner checks that the run began after its matching retry wait became due, the same original peer evidence remains Current, complete accounting and exact inputs agree, and current authority permits that specific ordinary retry. The actor consumes the fact after its existing safety barrier and retains no alternate synchronization or permit ledger. [Payments](Payments.md#ordinary-same-byte-retries) owns the fixed delay, one-use opportunity and remaining guards.

## Verification boundary

Independent clock/freshness data protects exact 5/60/7,200-second boundaries, floors, regressions, correction, proof loss, context/range mismatches and blocked states. Exposed static wallet envelopes and scripted loopback peers exercise actual durable source/scan/resume/publication behavior. Positive historical clock/owner cases use the real internal pure acceptance/evaluation path, with no public fake-clock, ready flag or PoW bypass. Old historical blocks are correctly stale under actual OS time. These source proofs do not replace selected Linux/macOS, actual host, authorized real-peer and named non-value network qualification. See [fixture provenance](../tests/fixtures/README.md) and [runtime acceptance](AgentRuntime.md#acceptance-before-a-spend-capable-release).

The owning [isolated Chipnet loopback check](../tests/fixtures/chipnet-reorg-m2d3-v1.json) ran with the OS clock. The one-header, zero-body tie run retained A as selected, published B and left B as the download cursor. After intact reopen, the next actual `getheaders` locator began at B. The resumed run accepted B2 and published the wallet rollback before either winning body was requested, then matched the pinned requests and accounting. Both bounded runs stopped without a terminal empty headers response and made no freshness or spend-readiness claim. Public-peer qualification requires separate evidence.

The synchronous helper now drives the same owned SyncRun next/accept engine used by [retained synchronization](ReadsAndSync.md). Blocking Work.execute holds no wallet/store borrow, captures original receipt evidence and returns a private single-use result; short owner-side steps verify current lifecycle, sources, cursor/next body and authority before publication. The foreground runtime supplies owner scheduling and actor barriers; detached-library witnesses alone do not qualify that service or a deployment.
