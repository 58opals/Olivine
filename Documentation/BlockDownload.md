# Bounded block acquisition API

`block_download::acquire(peer, profile, expected_header, spool_directory, limits)` obtains one complete raw block payload from one explicitly selected `SocketAddr`. It is Olivine-owned pure safe Rust/std, with zero third-party dependencies. This public one-shot API performs a fresh handshake and one exact block request, then closes that connection. The [bounded synchronization](Synchronization.md) coordinator also uses the same exchange on its one retained admitted connection for sequential requests. The separate [offline wallet scanner](Scanning.md) owns wallet effects/undo; synchronization and the [foreground runtime](Runtime.md) serialize header/store/wallet effects. The concrete peer connection/framing owner is shared with [contextual header acquisition](HeaderDownload.md). The executable's existing headers-client/replay behavior is unchanged.

```mermaid
flowchart LR
    Peer[Selected peer] --> Frame[Bounded framing and checksum]
    Frame --> Spool[Unlinked scratch file]
    Spool --> Payload[Immutable BlockPayload]
    Payload --> Parse[Complete body integrity]
    Parse -.-> Scan[Offline wallet scan and undo]
```

The returned `BlockPayload` proves complete framing, checksum and exact expected-header binding. Its immutable `bytes()` and raw/internal `block_hash()` retain the requested identity. `parse(block::Limits)` borrows those bytes through the [complete-body API](Blocks.md), which supplies transaction/token/CTOR/Merkle integrity. A checksummed malformed body can pass transport and then fail parsing; neither step alone supplies wallet coverage/readiness or full consensus. Keeping the owned payload separate from its borrowed parsed view avoids a self-referential object or an implicit second parse.

## Peer and framing profile

The caller must supply the exact accepted/checkpoint header and the selected [chain profile](ChainProfile.md); acquisition does not admit headers or select a chain. Mainnet uses magic `e3e1f3e8`, while chipnet uses `e2b7daaf`. Chipnet shares magic with testnet4, so magic, port, services and advertised height do not authenticate the selected chain. The requested raw SHA256d hash and exact 80-byte response header remain the binding.

Olivine advertises protocol70016, services0, `/Olivine:0.1.0/`, height0 and relayfalse, with zeroed version address records/ports. The handshake uses a fresh public eight-byte nonce from the supported OS entropy source and checked OS time; no wallet key is created. The selected peer minimum is70016, and NODE_NETWORK bit0 is required for arbitrary checkpoint history. These are Olivine receiver choices: pinned BCHN's actual minimum is31800, and NODE_NETWORK_LIMITED alone promises only recent288 blocks. A full-service claim still does not guarantee historical availability or honest behavior. The [reference inventory](References/chain.json) pins these distinctions.

Version/verack sequencing, bounded known version fields, canonical user-agent length at most 256 and self-connection refusal precede `getdata`. After the complete known version prefix and optional canonical relay byte, bounded trailing extensions are ignored; version payload EOF is not required. Empty `sendaddrv2` is accepted between version and verack. The exact inventory request is count 1, type 2 and the raw/internal hash of the expected header. Eight-byte ping receives the same-byte pong. Other bounded, checksummed announcements/address data/preferences/unknown commands are discarded without following their inventory or claiming to validate their internal semantics. Duplicate/out-of-order handshake messages and premature blocks fail the attempt.

Every frame validates the 24-byte envelope, selected magic, command/NUL padding, u32 length and SHA256d checksum. Ordinary payloads remain capped at2,097,152 bytes. Only exact `block` receives the separate2,000,000,000-byte valid-block ceiling plus the smaller local byte budget. This is a selected full-block receiver policy; BCHN's general frame allowance instead has ABLA lookahead rules, and the bound is not independent ABLA validation. No advertised block length causes a whole-frame allocation.

Matching canonical `notfound` inventory can report unavailability. Missing blocks may instead cause silence or disconnection; pinned BCHN does not generally send block notfound replies. Timeout/EOF/disconnect/resource failure is missing evidence, never proof that the requested block is nonexistent or invalid. Acquisition never mutates the accepted header or reports an empty wallet balance.

## Resource and scratch-file boundary

| `AcquireLimits` field | Default and purpose |
| --- | --- |
| `max_block_bytes` | 32,000,000 bytes: local spool and eventual owned payload budget, independent of consensus/ABLA limits |
| `max_received_bytes` | 64,000,000 bytes: all received frame headers/payloads in this attempt, including discarded traffic |
| `timeout` | 30 seconds: one absolute monotonic operation deadline; partial progress, interruptions and control traffic never reset it |

Explicit `SocketAddr` input keeps DNS outside the bounded operation. Socket reads/writes use the remaining deadline, with elapsed checks around local work and before success. Safe std cannot forcibly cancel an OS entropy/filesystem operation already blocked in the kernel; these checks prevent a late success, not hard preemption of those calls. Local resource/storage errors remain separate from malformed protocol data. A smaller configured budget makes acquisition unavailable, not consensus-invalid.

The caller supplies an existing private0700 directory. Acquisition uses a new regular0600 file, verifies directory/file ownership and identity, and unlinks the scratch name before writing payload bytes. Payload reception/hash/writes use at most64-KiB chunks. After exact length/checksum/header verification, it loads the actual complete spool through a fallibly reserved local buffer and rechecks loaded checksum/header before returning immutable bytes. Success, failure, drop or process exit closes the unlinked handle. A crash between creation and unlink may leave an empty scratch name, never partial eligible data; existing files are not overwritten or promoted. There is no durable cache, partial resume, fsync promise or wallet-publication effect in this temporary storage boundary.

Independent static wire/large-body fixtures and scripted loopback peers exercise the [transport conformance cases](../tests/fixtures/README.md). Synthetic headers are explicitly unmined and never chain-admitted. This evidence does not qualify a real peer, live chipnet/mainnet, OS entropy/storage lifecycle, wallet scan, custody, deployment or value transfer. Those retain their separate acceptance in [AgentRuntime](AgentRuntime.md).
