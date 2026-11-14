# Local wire library

Olivine implements the fixed local version-1 framing and typed message codecs in pure safe Rust/std, with zero third-party dependencies. The library reuses the owned bounded JSON parser, address/request normalization and existing public projections. [LocalProtocol](LocalProtocol.md) and [ProtocolRecords](ProtocolRecords.md) define the exact bytes, schemas and owner data. [Owned endpoint and client-input library mechanisms](LocalBoundaries.md) are also implemented. The [foreground runtime](Runtime.md) supplies descriptor-owned dispatch for the scoped CLI and [stdio MCP bridge](Runtime.md#mcp-stdio-bridge).

```mermaid
flowchart LR
    S[Owned UnixStream] --> F[Bounded byte frame]
    F --> C[Strict typed codec]
    C --> A[Required runtime authority]
    A --> P[Existing typed projection]
    P --> E[Fixed reply encoder]
    E --> W[Guarded nonblocking write]
```

Framing and parsing produce data. The runtime must own the actual session/descriptor relationship, current authorization, clock/effect barriers, queue ordering and final disclosure. A parsed message, normalized digest, transport phase or encoded frame supplies none of that authority.

## Typed messages

`local_protocol::decode_request` validates the closed local envelope and ordinary `Request` and `Command` schemas. It returns a typed Request or a safe close/reply classification. The foreground shares that envelope parser and handles owner block discovery through a private request disposition. The typed owner discovery client uses the existing checked connection. `Command::normalized` retains the fixed thirteen effect tags and payload grammars. Parsing supplies no effect authority. Authentication parsing and encoding preserve the hello, challenge, authenticate, ready and unavailable fields. Actual HMAC, context, eligibility and one-use challenge acceptance remain with wallet authentication. [Current server catalogue](Runtime.md#supported-server-methods)

Local replies contain Data directly in result or the fixed safe error directly in error. Existing SDK/MCP public-result wrappers remain unchanged. ReadResponse supplies its typed Data directly without a serialized JSON round trip. Typed owner status, credential delivery and revoke acknowledgment encoders enforce their closed variant grammar. A received Reply is data and can be converted to the existing public-result format or the expected typed owner result. Credential decoding reuses the existing clearing CredentialKey type; it does not issue or enroll a key. No error serializes an SDK description, arbitrary exception or raw request body.

Owner clock status is a separate typed query with empty parameters and a single `clock_status` member in successful Data. It uses the established request/reply envelope and leaves OwnerStatus and control acknowledgments unchanged. The runtime supplies the accepted or rejected observation and checks the current owner before disclosure. [Owner clock status contract](LocalProtocol.md#owner-clock-status)

Owner runtime version is a separate typed query with empty parameters and a single `runtime_version` string in successful Data. The reply reader checks its exact shape and allowed display bytes. Authentication, current owner checks and final disclosure remain with the foreground authority. [Owner runtime version contract](LocalProtocol.md#owner-runtime-version)

A logical result that exceeds the fixed wire representation is refused before output as unsupportedData. History is never silently truncated to fit a frame. Full ASCII correlation IDs and all integer/hex/cursor/selector rules stay with LocalProtocol. The codecs use no general schema engine, transport/provider framework or floating-point conversion.

## Owned incremental framing

FramedStream owns one nonblocking UnixStream, at most one input frame and one pending output. Frame bytes have redacted Debug and best-effort clearing on Drop; compiler/allocator/kernel copies are outside a protected-memory guarantee. No stream descriptor accessor, Clone or background output task is exposed.

The four-byte prefix is big-endian; body length is checked before fallible allocation. Authentication frames are at most 4096 bytes under one original five-second deadline from construction, including idle waiting and every auth read/write. Application frames are at most 262144 bytes; an idle application read allocates no body and starts its thirty-second deadline on the first successful prefix read. The conservative before-IO observation fixes that start, and after-IO checks cannot extend it. Short, Interrupted and WouldBlock progress never resets a deadline. Each poll performs at most one bounded underlying IO operation.

start_write performs the first nonblocking attempt immediately and fixes its write deadline; a second pending output returns Busy without replacement. Pending.started records only actual prefix/body byte progress. Fatal framing/IO/deadline failures poison the connection; boundary EOF closes it. Switching to application frames requires idle input/output and unexpired auth time and changes transport limits only. The foreground authority guards every initial/resumed protected write and closes stale output; there is no detached unchecked output queue.

## Acceptance boundaries

Independent static byte/schema/normalization/resource/timing fixtures and actual Unix socket pairs verify the library mechanisms. Exact boundary timing and short/Interrupted behavior use private production kernels, with no public fake clock/provider. These witnesses do not qualify authenticated descriptor handoff, owner service responsiveness, an independent MCP host, deployment filesystems or live peers. Those requirements retain their own acceptance.
