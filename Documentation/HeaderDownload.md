# Bounded contextual header acquisition

`header_download::acquire(peer, &chain, limits)` obtains one decoded header batch from one explicitly selected peer using the profile and selected path of an existing `Chain`. It uses Olivine-owned safe Rust/std with zero third-party dependencies. The result is up to 2,000 raw 80-byte headers in response order. The caller supplies them to `ChainStore::admit_batch` with a separately healthy clock to perform contextual validation and durable publication.

## Request and transport ownership

One crate-private concrete peer connection owns modern handshake ordering, profile magic, framing/checksums, aggregate received-byte accounting, socket deadlines and ping/pong for both this API and [block acquisition](BlockDownload.md). Block streaming/spooling remains with its existing owner. The block API retains its public signature, limits and payload ownership; its existing error path reexports the canonical shared type.

The request uses protocol version 70016, a canonical CompactSize locator count, internal-order locator hashes and a zero stop hash. Locators follow the actual selected path from tip toward the fixed checkpoint, including checkpoint exactly once last. Match the pinned BCHN stepping order: emit a position, compute the next using the current step, then double the step after more than ten positions have been emitted. Tip offsets begin `0..11, 13, 17, 25, 41, ...`, saturating at checkpoint. The local locator cap is 64; the existing bounded graph requires fewer entries. A peer-reported height never selects an anchor.

The connection requires the selected modern version/full-block service and refuses a reflected local nonce. It rejects block/header data read during handshake before a request, and repeated version/verack during the response. Valid pings receive pongs. Unused bounded control frames are checksum/budget checked before their semantics are ignored. No automatic retry, discovery, persistent session or batch loop occurs in this public acquisition API. The synchronization coordinator can perform the same bounded exchange on its one retained admitted connection, without repeating the handshake for each sequential header or block request. The coordinator has a crate-private variant anchored to an actual known branch tip, so lower-work fork downloads can continue before selection changes; the public API retains selected-path behavior.

## Response and resources

`AcquireLimits` has `max_received_bytes:u64` and `timeout:Duration`, defaulting to 64,000,000 bytes and 30 seconds. The single absolute deadline includes entropy/timestamp preparation, connection, handshake, controls and response; progress never restarts it. Safe std checks the deadline around OS calls but cannot forcibly interrupt a blocked entropy/filesystem call.

A headers frame above 162,003 payload bytes fails before its payload is read or allocated. Other ordinary frames retain the 2-MiB limit and complete-frame received-budget reservation. A block frame is refused without reading its body. Decode a canonical count from zero through 2,000, followed by exactly 80 header bytes and a canonical zero transaction count per entry, then require complete payload consumption. Allocation is bounded and fallible; refusal returns an explicit acquisition error without a partial header list.

The first returned header must name one exact requested locator as parent. Each later header must name the preceding returned header's computed hash. These checks associate the response with the request and preserve internal linkage. The [contextual chain/store](ChainProfile.md) separately owns required difficulty, PoW, timestamps, support interval, work, branch selection and persistence.

## Composition and evidence boundary

Acquisition borrows the Chain and changes neither it nor a store or wallet. An empty result records only that peer's empty response. It establishes no global best-chain, current freshness or wallet coverage. The [bounded coordinator](Synchronization.md) orders successful durable header admission before wallet reconciliation/scanning, stops on store publication uncertainty and reconciles stores that advanced separately. Authority/client read-only exposure, real host/network qualification and payment authority remain later work.

Independent static frames and loopback peers protect the exact request/response contract, profile boundaries, malformed inputs and budgets/deadlines. Historical returned descendants have a separate admission/store-reopen composition check; synthetic large/path cases are not contextual or mined-header admission. See [fixture provenance](../tests/fixtures/README.md). Source/loopback evidence does not qualify real peers, production custody, supported-host behavior or live payments.
