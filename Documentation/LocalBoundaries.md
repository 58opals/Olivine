# Owned local endpoints and client credential boundaries

Olivine implements a safe Rust/std library for writer-leased Unix endpoints, narrow owner/client credential inputs, ordinary pinned server-proof verification and the explicit status-only inspection contract. It uses zero third-party dependencies and the existing [wire codecs](LocalWire.md), [wallet authority](Wallet.md) and [protocol contract](LocalProtocol.md). The [foreground runtime](Runtime.md) composes these primitives with unsubmitted prepare/cancel dispatch, reserved owner scheduling, guarded descriptor/session writes and scoped CLI clients. The [stdio MCP bridge](Runtime.md#mcp-stdio-bridge) uses the same integration credential and descriptor boundaries.

```mermaid
flowchart LR
    W[Wallet: one writer] --> L[Opaque cloned-handle lease]
    L --> O[owner.sock]
    L --> A[agent.sock]
    O --> F[Owned framed descriptor]
    A --> F
    B[Checked owner.bootstrap] --> K[Owner-only key type]
    E[Three integration variables] --> I[Integration credentials]
    K --> P[Pinned server proof check]
    I --> P
    K --> V[Owner-only inspection verifier]
    V --> J[MAC-authenticated ephemeral identity]
    J --> R[Ready then fixed bound status]
    S[Inherited FIFO stdin] --> U[Raw material or recovery frame]
    U --> C[Explicit initialize/recover creators]
    C --> N[New locked store; writer released]
    Q[Typed integration issue] --> X[Writer-free protected output]
    X --> Y[New private raw32 file]
    Q --> M[Keyless CLI metadata]
```

The lease carries directory/lock handles and identity, without wallet state or keys. RPC client credential inputs do not acquire the writer or inspect the snapshot. Explicit fresh initialization and encrypted-package recovery are separate short-lived creator owners, not credential readers or missing-store fallbacks. Parsing/proof computation remains data processing; the actual runtime must bind authenticated sessions to accepted descriptors and enforce current admission/disclosure.

## Endpoint lifetime

Wallet::bind_local_endpoints verifies the current wallet source and derives a WriterLease from the already held stable writer and directory handles. LocalEndpoints owns two nonblocking listeners and that lease. Wallet remains independently mutable; dropping Wallet first does not release the exclusive writer while leased handles remain. No lock unlock, raw handle or mutable authority is exposed by the lease.

The fixed owner.sock/agent.sock names must both be absent before binding. Existing live/stale sockets, regular files or symlinks are refused unchanged. The directory must retain its 0700 owner/identity; sockets retain the recorded pathname identity, owner and 0600 mode. Capture follows owned bind beneath the private root, without equating a socket descriptor inode to the pathname inode. Trusted operator/OS ancestor resolution and the documented same-user threat boundary remain unchanged.

Before acceptance and cleanup, identities are rechecked. A partial bind or close removes only matching nodes created by that attempt. Replaced/unrelated paths are preserved. Explicit close reports failures; Drop performs owned-only best effort and makes no repair claim. Empty UID/publication probes likewise preserve changed parent/leaf identities. Cleanup closes listeners before removing owned nodes and releases the writer lease last. An unresolved stale endpoint requires a separately explicit recovery decision.

poll_owner and poll_agent return owned FramedStream through their fixed listener. A conservative before-accept Instant anchors the original authentication deadline, so setup/check time cannot renew it. These methods do not supply the actual runtime's connection quotas, scheduling or authenticated role/session map.

## Client credentials and proof

read_owner_bootstrap reads only the fixed 32-byte regular 0600 owner.bootstrap after private-root/file UID/mode and pre/post identity checks. That reader writes only its explicit bounded empty UID probe; no snapshot, writer-lock opening or missing-bootstrap creation occurs. Protected integration output below is a separate explicitly selected client write capability. OwnerBootstrapKey is a separate opaque role type over existing clearing storage and has no public raw-key conversion to integration credentials.

integration_credentials reads only OLIVINE_INTEGRATION_ID, OLIVINE_CREDENTIAL_GENERATION and OLIVINE_CREDENTIAL_KEY. ID/generation/key grammar is exact; absent/malformed configuration never falls back to an owner credential or file lookup, and does not load protected credential files automatically. Diagnostics redact credential/input contents. Convenience hello methods use the existing OS nonce source; they create no wallet key or authenticated session.

ExpectedServer has fixed locked-owner, unlocked-owner and integration factories. Unlocked contexts require configured nonzero wallet and recovery-generation pins; locked owner uses the exact zero pair. answer_challenge validates role/network/pins/echo/generation, verifies the existing server-labelled HMAC and produces the client-labelled proof with the existing transcript implementation. It retains no key, has no timer/one-use/session state and performs no connection establishment. Configured integration convenience additionally requires the original hello to match its configured principal/generation. No identity discovery fallback is provided by these ordinary factories or answering APIs.

The separate `runtime_client::inspect_owner(directory, profile)` entry point uses the same checked opaque OwnerBootstrapKey/endpoint/framing owners with a crate-private owner-only verifier and a fixed GetOwnerStatus purpose. It retains the original owner principal0/generation1, role/profile/challenge-generation/original-nonce and complete zero/nonzero pair checks, verifies the unchanged server MAC before authenticated context/client proof and reconstructs principal from the original hello. Public ExpectedServer/OwnerContext and old pinned/locked/integration checks stay unchanged; there is no public key getter, raw-key constructor or generic unpinned context.

Only the ephemeral authenticated profile/pair survives bootstrap disposal. Complete Ready precedes exactly `get_owner_status`, correlation `inspect-owner`, empty params; its successful closed OwnerStatus must match that profile/pair and the existing five-state validity rules. Runtime transition guards may refuse instead, and status never confers readiness or a later effect permit. Every key/socket owner ends before CLI stdout; remote/local failures collapse to generic unavailable for inspection only. It never reads stdin, persists pins, acquires a wallet/header writer, restarts or repairs endpoints. The existing owned empty UID probe and possible runtime maintenance rule out universal zero-write/unchanged-Snapshot claims. See [the full inspection contract](Runtime.md#explicit-owner-identity-inspection) for output, deadline and evidence limits.

## Protected owner input and controls

read_unlock_stdin safely duplicates the inherited stdin handle, requires held FIFO metadata and reads raw bytes through EOF with a 1025-byte oversize sentinel. It accepts 16..1024 bytes, preserving NUL, non-UTF-8 and final newline, and rejects other descriptor types or oversize without waiting for EOF. UnlockMaterial reuses the existing clearing/redacted representation. Initialize, owner unlock, owner export_recovery and owner rotate_passphrase each consume stdin once after pure syntax validation. Initialization reads before acquiring its short-lived writer; the RPC adapters read before connecting or presenting the request to the serialized authority. No argv/environment passphrase or terminal helper is introduced.

The separate internal owner-control validator permits only status/unlock/shutdown while locked, preserving ordinary unlocked owner validation for metadata/effects. It does not execute a process command. Successful unlock/lock retires the old context; failed unlock preserves it. The [foreground runtime](Runtime.md) owns the specific final control acknowledgment, connection retirement, safety ordering and uncertain-state stopping/reopen behavior.

The [vault-passphrase adapter](Runtime.md#owner-vault-passphrase-rotation) uses the same protected input and explicit unlocked-owner pins. Its client strictly consumes existing OwnerStatus and requires Unlocked/profile/wallet/recovery correspondence before ordinary stdout. The server retains only captured public status and private resulting Snapshot pins; secret Commands never enter reply recipes. It preserves sessions and has its own latest-time/source handoff guard, separate from Control retirement/time exemptions. Lost output can follow committed rotation, so no automatic resend or key fallback occurs.

## Explicit fresh creator boundary

The separate [initialize command](Runtime.md#explicit-fresh-initialization) links the existing public FIFO reader/getter directly to `Wallet::create`. It accepts only explicit profile/new path and raw inherited phrase, uses the existing actual OS entropy/time and fixed profile state, and drops the returned locked Wallet/writer plus input before its fixed acknowledgment. It adds no public provider/accessor, deterministic creator, ordinary-client store authority or wire method. Passing an OsString path unchanged is distinct from filesystem creatability: a selected namespace can reject a literal opaque name through the existing storage error, without a production validator, lossy conversion, normalization or alternate path. The [filename qualification](../tests/fixtures/runtime-cli-initialize-filename-qualification-v1.json) binds that setup separately from parser admission and preserves both portable success and the conditional original opaque-success recipe. Existing nodes refuse unchanged; failed two-file publication or later stdout can leave partial/complete state. There is no retry, cleanup/repair, bootstrap replacement, rollback, reopen or auto-start. Disposable public-phrase fixture calls are not operator custody or selected-host qualification.

## Explicit offline recovery boundary

The [recover creator](Runtime.md#explicit-offline-package-recovery) uses `read_recovery_stdin` to safely duplicate and admit the inherited held FIFO, returning two existing clearing/redacted UnlockMaterial values. Its closed frame is `[u16LE recovery_length][recovery raw bytes][u16LE new_length][new raw bytes]`, each16..1024 bytes, exact EOF and total36..2052 bytes. Binary/NUL/LF/non-UTF8 values are preserved; equal contents are allowed. Malformed/truncated/trailing/concatenated input, read errors, non-FIFO descriptors or the2053-byte oversize sentinel refuse generically. Interrupted reads retry as before. A complete in-range pair held open waits without owning a store writer; package/destination access follows EOF. Existing single-phrase modes and crate-private secret construction remain unchanged.

The creator reads only the selected public encrypted regular file, capped at67,109,008 bytes, with pre-open symlink/special-name rejection, held/named identity and bounded max+1 growth checks. It acquires no source Wallet/Directory writer or package repair capability. The existing SDK authenticates those unchanged bytes before new-directory publication and returns locked/restricted. Both phrase values, framing/package buffers and any locked writer drop before ANY stdout on success or error. Fixed recovered metadata and generic unavailable disclose no IDs, paths or secrets. No extra unlock, metadata getter, endpoint, service, retry, adoption, target cleanup or rollback follows. Partial publication, durability uncertainty and failed acknowledgment can leave state; existing targets and input package remain preserved. Trusted-OS std checks do not promise atomic hostile-path resolution, bounded kernel I/O latency or guaranteed erasure.

## Owner encrypted recovery export boundary

The owner export adapter accepts only the public `filename` parameter and explicit unlocked wallet/recovery pins, then uses the same held raw FIFO reader for the new recovery phrase. `local_protocol::export_filename_from_params(&[u8])` is a pure bounded filename-object parser for the binary/library boundary. It reuses the private JSON parser and existing export basename predicate, returns only the unchanged validated String, performs no IO and grants no authority. The accepted name is 1–128 ASCII bytes, first alphanumeric and then alphanumeric/period/underscore/hyphen, excluding `wallet.oliv`, `owner.bootstrap` and `wallet.lock`. No secret placeholder, public JSON interface, Wallet getter or alternate parser is needed.

The pinned authenticated owner request reaches the existing held Wallet's create-only exporter; the client opens no snapshot, header, package reader or writer lease. The encrypted package stays inside that private wallet directory. The client consumes the strict typed five-field public receipt and checks its filename against the requested name before printing public DATA. It retains only that public filename across request disposal, without retaining the phrase-bearing Command or redispatching export. This receipt path is separate from CredentialOutput's fixed32 plaintext integration-key sink and creates no package copy, file-reading capability or redelivery route.

Export needs an unlocked current owner/source/session and healthy accepted time at or after the retained effect floor, even though conservative owner inspection can remain available during clock uncertainty. Current source and the latest accepted time also guard every receipt descriptor write. The SDK uses the supplied pre-KDF Clock and does not resample inside encryption/publication; a later failed guard or output can follow completed publication. A post-link storage error may lock and mark uncertainty while leaving a complete package. Preserve existing nodes, source and any published artifact; never infer absence, overwrite, repair, roll back, retry or append a response suffix. Safe Rust clearing and trusted-OS checks do not promise hostile same-user isolation, guaranteed erasure or natural power-loss qualification.

## Protected integration output

`runtime_client` reexports `CredentialName` and `CredentialOutput`. `CredentialName::new(String)` performs the pure single-ASCII-basename check: 1–64 bytes, first alphanumeric, then alphanumeric/period/underscore/hyphen. `CredentialOutput::prepare(state, output, name)` checks that the resolved canonical path is outside the resolved state root, opens only an existing exact 0700 effective-owner output parent, retains its held/named identity and refuses every existing final leaf. The narrow sink has no Wallet, Directory writer, lease, snapshot/header reader or bootstrap-creation capability. Preparation happens before RPC but does not reserve the final name.

Consuming `write(&[u8;32])` publishes exactly those raw bytes, including NUL/LF, with no added terminator. It creates a checked 0600 same-parent temporary, writes/flushes/syncs complete contents, then hard-links exclusively to the selected absent name. Parent sync and final held/named private-file mode/owner/length/identity checks precede success. No rename/overwrite/copy fallback or permission/ownership repair is supplied. Only matching owned temp nodes are eligible for best-effort cleanup; replacements and an already published destination are preserved. A failed cleanup can leave residual plaintext.

A post-link sync/check error can leave a complete but uncertain final file. A later stdout error likewise leaves successful publication intact. The client reports safe local failure without undoing remote consumed issuance, retrying or rotating. A valid keyless consumed reply creates no final file/secret temp and cannot redeliver its old key. [The executable contract](Runtime.md#protected-integration-credential-output) owns exact keyless written/consumed metadata and exits; the unchanged wire still carries delivered plus a key on first disclosure. Runtime source/session/final-time checks guard server descriptor writes, and a later local file carries no freshness or current-authority permit.

This is explicit persistent plaintext integration MAC-key storage under the trusted local OS account. It is not seed/bootstrap export, encrypted custody, ACL inspection or hostile same-account isolation. The existing owned UID-probe exception remains narrow, and an output path grants no wallet writer or arbitrary file-read authority.

## Proof boundaries

Independent MAC/outcome matrices, real private filesystem/socket fixtures and inherited-pipe tests establish these library mechanics. Wrong-UID policy kernels are distinct from actual cross-user qualification; no hostile same-account or atomic path-race immunity is claimed. Client connect/backlog waiting is not covered by the post-connect framing timeout. Actual persistent service, scheduler, client/host/deployment and authorized-network evidence retain their full acceptance.
