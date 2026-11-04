# Changelog

## Unreleased

- Specify authenticated, explicitly pinned owner encrypted recovery export through the existing private-directory publisher. Keep the action unretained, read its new phrase through the protected raw FIFO, return only a typed public receipt, and require current source/owner plus healthy accepted time at admission and every receipt handoff. Preserve any completed package after reply, stdout or post-link uncertainty without retry, rollback or redelivery; dependency and qualification limits remain unchanged.

- Add explicit fresh-wallet initialization with only profile/state-directory operands and protected inherited raw FIFO input. Reuse the existing OS-backed creator, release its locked writer/input before a fixed initialized acknowledgment, and preserve preexisting or uncertain partial state without retry, adoption, repair or rollback. Keep owner RPC inventories and all custody/host/network qualification limits unchanged.

- Add explicit protected owner enrollment/rotation through paired credential output operands. Publish exactly 32 raw integration MAC-key bytes through a checked 0600 temporary and exclusive hard link under an existing private 0700 parent outside state; emit only keyless written/consumed metadata. Preserve consumed-first receipts, no-overwrite and truthful local delivery uncertainty without automatic resend/rotation or rollback. Static fixtures and implementation are distinct from completed validation and selected-host/custody qualification.

- Expose nine existing non-secret owner effects through the authenticated CLI, keeping ordinary owner admission twenty-two, agent twelve and locked-owner three. Preserve explicit pins, typed params, caller request keys and one-shot output; unsupported owner prepare/submit remain excluded. Add frozen both-profile effect answers, role/schema cases and exactly three current qualifications for preserved historical argv captures. Remaining owner export/recovery/passphrase/control workflows, stdio MCP and selected-host/network qualification remain pending.

- Expose all twelve scoped agent methods through the authenticated CLI, including existing receive/synchronize/prepare/submit/cancel effects. Preserve closed schemas, explicit identity pins, caller request keys, one-shot behavior and explicit owner admission. Add independent admission/diagnostic cases and real-executable authority composition with explicit synthetic accepted time; full owner workflows, stdio MCP and host/network qualification remain pending.

- Add complete-history owner enablement with a canonical recovery-state commitment, one normalized publication, publication-sequence acknowledgment and permanent replay/refusal history. Preserve incomplete package recovery, known liabilities and all future payment obligations without new dependencies or wire fields.

- Add exact owner approval/rejection with immutable retained decisions, Required signing/finite ordinary handoff, precise approval captures at every guard and clock-safe effect-before-End acknowledgment. Preserve old replay/tombstones, intact custody history and zero dependencies.

- Add retained owner payment-policy selection and unsigned pending approval, preserving immutable origins and prior attempts. Current policy revisions guard every ordinary admission/write without resetting sessions or retry delays. Policy, receipt and unsubmitted closures publish atomically before sender retirement and acknowledgment. Add compatible policy-preserving recovery3 with restricted fresh authority.

- Add durable unsubmitted payment preparation/cancellation with immutable previews, operation-derived reservations/account gate, burned change frontiers and atomic restart/authority/lifetime invalidation. Submission intent and internal owned signing retain exact verified bytes in ready. First durable ordinary admission and ordered nonblocking peer handoff retain counters/liability through failure and restart. Exact current confirmed/conflicted accounting releases known liability; support loss restores it with permanent ordinary retirement. Add meaningful populated-prior Undo checkpoints and scope-preserving passive reconciliation; add finite same-byte ordinary admissions with30/120-second delays, fresh bounded reconciliation, current generation under immutable origin, full restart waits and conservative exhaustion.

- Add a foreground non-payment authority and pinned read-only clients with owner scheduling, current output guards and retained unsupported-intention refusals.

- Add owned Unix endpoint leases, narrow locked-owner validation and pinned client credential/proof/protected-input primitives.

- Add fixed local authentication/request/reply codecs and owned nonblocking Unix framing with bounded buffers, absolute deadlines and safe owner-result/error serialization.

- Add authorized library read projections and retained synchronization identity/status with explicit restart reconciliation. Split peer acquisition into owned, single-use work while retaining one source-verified publisher and exact original receipt evidence. Full owner/payment/MCP workflows and deployment qualification remain pending.

- Add library owner credential lifecycle, explicit terminal expiry maintenance, single-use HMAC contexts and authenticated integration receive. Retain exact chain proof across typed authority metadata publication; recheck time/current authority before disclosure. Full owner/payment/MCP workflows and deployment qualification remain pending.

- Store canonical non-payment credentials, grants, request bindings and receive/synchronize operations. Preserve historical generations and consumed delivery receipts; isolate owner receive replay by principal/tag/key. The foreground runtime now owns descriptor/session composition; full owner/MCP adapters remain pending.

- Add bounded durable selected-peer synchronization, current-source verification, clock-health/freshness policy and schema 2 observations with process-local proof lost on restart. Preserve header-store-before-wallet ordering, high-water marks and explicit partial/error states; foreground/read-only exposure is supplied by the runtime; payments/full owner/MCP workflows remain pending.
- Add bounded mainnet/chipnet contextual header acquisition with selected-chain exponential locators, exact getheaders/headers framing and explicit separate admission. Share one concrete peer transport with block acquisition; the explicit bounded coordinator owns store/wallet ordering.
- Add durable offline selected-chain wallet scanning, CTOR-safe UTXOs, gross confirmed history, reversible block effects and coverage diagnostics through atomic encrypted snapshots. Write authenticated plaintext schema 2 with strict legacy schema 1 reads and unchanged recovery-package schema 1; checked live eligibility is owned by the separate synchronization path; spending authority remains pending.
- Add one-shot mainnet/chipnet block acquisition with explicit peer/header binding, bounded framing/absolute deadlines, chunked hashing, unlinked scratch storage and immutable complete payloads for separate body parsing.
- Add bounded borrowed complete-block parsing with canonical transaction/token syntax, exact expected-header/CTOR/Merkle integrity and separate local resource refusal. Explicit bounded synchronization is owned by its separate coordinator.
- Add immutable plain-BCH P2PKH transaction serialization, exact full-u32 `0x41` signature digests, verified BCH Schnorr finalization and deterministic offline input/fee/change planning with independent signed-byte/txid fixtures.
- Add independently implemented secp256k1/BCH Schnorr, CashAddr, private BIP32 derivation, Argon2id and XChaCha20-Poly1305 with fixed independent vectors.
- Add bounded checkpoint-relative chainwork/branch selection and separate durable contextual snapshots with deterministic restart and explicit publication uncertainty.
- Add a locked owner wallet library with encrypted custody, durable address request replay, passphrase rotation and restricted recovery. Unsubmitted preparation/cancellation is described above; full owner/MCP adapters remain pending.
- Add streaming SHA-512, RIPEMD-160, HMAC-SHA-256/SHA-512, HKDF-SHA-256 and keyed/variable-digest BLAKE2b in an independently implemented, dependency-free Rust library.
- Add bounded ASERT/contextual-header validation for the pinned mainnet/chipnet profiles, with atomic batch rejection and separate live-clock admission versus deterministic replay.
- Add read-only `verify-headers` for hexadecimal/raw descendants and existing mainnet OLIVHDR1 snapshots, preserving source files and legacy downloader behavior.
- Establish pure Rust with no third-party dependencies, including build and test dependencies, as an implementation principle.
- Replace `bitcoin_hashes` and its transitive `hex-conservative` and `arrayvec` dependencies with Olivine-owned SHA-256 and double SHA-256, preserving incremental checksums and the existing wire and storage formats.
- Validate each downloaded or stored header's proof of work against its declared compact target and BCH mainnet's proof-of-work limit. Reject zero, negative, overflowing or excessive targets and hashes above the target.
- Recheck existing snapshots on open and before replacement without changing the file format. Stop on invalid work without retrying or saving any part of the rejected batch.
- Use real mined BCH header fixtures for successful download, storage, sync, watch and reconnect tests.

The network downloader's declared-target checks do not compute BCH's required difficulty or validate timestamps, accumulated chainwork or fork selection. The contextual library/replay APIs have their separate bounded validation contract.

## 0.1.0 - 2026-10-25

Initial trusted-peer Bitcoin Cash headers-client release.

- Add a pure Rust Bitcoin Cash mainnet headers client for one explicitly configured peer and trusted checkpoint.
- Complete the `version`/`verack` handshake and download batches of up to 2,000 headers, checking message integrity, bounded parsing and sequential header linkage.
- Save headers in a checksummed file bound to the original checkpoint, using atomic replacement and an exclusive companion lock. Validate saved progress and resume from its tip after restarting.
- Add `--sync` to download successive batches until the peer returns no headers, and `--watch` to poll for new headers and report the latest height and hash.
- Retry transient network failures in `--sync` and `--watch` against the same configured endpoint up to three times, waiting 1, 2 and 4 seconds. Reconnect from the committed tip without resetting saved progress. Single-batch mode fails immediately on a connection failure.
- Stop on chain divergence, malformed protocol data or storage corruption, preserving committed progress.
- Provide the project under the MIT license and include notices and license texts for the locked third-party dependencies.

The client trusts its selected peer for consensus and chain selection. It does not independently validate proof of work, difficulty, timestamps or chainwork, and it does not recover automatically from reorganisations. Full blocks, transaction and script validation, wallet features, a GUI, RPC, a mempool and Utreexo remain outside this milestone.
