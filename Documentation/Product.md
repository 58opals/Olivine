# Olivine product contract

**Self-custodial Bitcoin Cash for people and local applications.**

A local MCP wallet runtime built entirely in safe Rust, with zero third-party Cargo dependencies and owner-controlled payment modes. See the [platform and build profile](AgentRuntime.md#platform-and-build-profile) and [HTTPS transport requirements](Synchronization.md#chipnet-over-https).

Use the terminal to operate a local Bitcoin Cash wallet or connect a local application through MCP. One local authority owns the wallet, its keys, encrypted state and payment operations. Run `olivine` to see how to start guided setup on macOS or with an explicit wallet directory on Linux. Guided setup starts the authority on demand. A local MCP client connects to the stdio bridge, which authenticates to the authority with a scoped integration credential. Use Olivine directly without an app, hosted wallet or mandatory indexer. [Install on macOS](Install.md#install-from-the-repository-url) · [Try the Linux development build](../README.md#try-the-linux-development-build)

## Payment workflow

The authority starts locked. The owner supplies the passphrase privately in Terminal or through protected input in the dedicated setup flow. Guided `setup onboard` grants wallet reads and receive requests. A separate payment grant permits preparation, submission requests and cancellation. Owner status reports the wallet-wide mode and policy revision alongside coverage, spending blockers and client permissions.

- **Owner Approval** (`approvalRequired`) is the default for ordinary initialization. Submission records an unsigned pending approval. The owner uses `setup payments` and `setup payment` to inspect the exact recipient, amount, fee and original expiry before deciding. The decision remains subject to the original lifetime and authority checks. The client can retrieve the retained outcome after reconnecting.
- **Yolo Mode** (`autonomous`) requires explicit owner opt-in. Use `setup dedicated` with a new directory to create a fresh payment wallet in this mode and give one named client payment access. The active mode governs all payment grants on the wallet's single account in the first profile, including grants issued before a mode change. A valid prepare/submit grant can spend the full eligible BCH balance, including later receipts, without Olivine per-payment approval, a recipient allowlist or a spending budget. Host tool approvals still apply. [Dedicated payment setup](Install.md#provision-a-dedicated-payment-wallet) · [Enable Yolo Mode](Install.md#enable-yolo-mode-for-a-dedicated-wallet)

The owner can change the mode or revoke a client. Neither action can recall an already handed-off payment. An integration cannot approve its own payment, change the policy or retrieve keys through its credential. Existing wallets retain their stored policy; final checkpoint restores start restricted and require Owner Approval. [MCP walkthrough](MCP.md) · [Payment lifecycle](Payments.md) · [Runtime specification](AgentRuntime.md#wallet-and-payment-profile)

## Capability and maturity

| Surface | Implemented | Local evidence |
| --- | --- | --- |
| MCP and owner control | Thirteen scoped tools over MCP 2025-11-25 stdio. Authenticated owner CLI for status, running authority version, unlock, grants, policy, payment discovery, approval and revocation. | Disposable executable and loopback checks exercise initialization, discovery, calls, authentication, disconnect and retained outcomes. |
| Incoming payments | A configured, unlocked wallet observes and matches complete payments locally. The terminal and MCP receipt feed expose the same per-output history through reconnection and chain reorganization. | Scanner, encrypted checkpoint, peer and executable tests cover match, confirmation, rollback, reconnect and authorization. [Receipt interface](MCP.md#follow-incoming-payments) |
| Payments | One plain BCH P2PKH recipient per operation. Exact approval, internal signing, durable request keys and bounded relay. Reconciliation preserves unresolved liabilities and distinguishes confirmed accounting from handoff. | Ordinary executable checks use actual OS time and historical chain fixtures to verify spend refusal. Owning tests use explicit test-only accepted time for positive approval and relay semantics. |
| macOS runtime | Native Apple silicon with local APFS is the first operating profile. A managed or explicitly started foreground authority holds the exclusive writer. Both use owner-private files, locked startup and explicit endpoint recovery. | Local native runs exercise restart, exclusive ownership and recovery. Process-crash checks cover the tested failure cuts. |
| Encrypted recovery | A final checkpoint retires the original wallet and preserves its retained address and authority history, payment liabilities and contextual headers. The restored wallet starts locked and restricted until the owner confirms exclusive succession. The legacy encrypted package restores known address ranges but leaves authority history incomplete. | The [macOS recovery walkthrough](Install.md#recover-a-wallet-from-a-final-checkpoint) covers owner cutover. Controlled-time fixture relay and live deployment have separate evidence requirements. |
| Historical watch service | Separate framed pipe protocol for checkpoint-inclusive balance, history and UTXOs. Durable version 2 can page complete historical views. | Local loopback tests cover acquisition, interrupted fork recovery, durable reopen and 1,025-row history reconstruction. It exposes historical accounting outside the MCP catalogue and confers no spend readiness. |

The software custody model trusts the local OS and account, including control of the private wallet and credential paths. An integration credential authorizes its scoped calls. The same-user boundary provides no isolation from hostile processes running under that account. [Local protocol](LocalProtocol.md#authority-and-transport)

## Chain and resource bounds

| Network | Inclusive wallet checkpoint | Refuse a new header when its parent's 11-header median time past reaches |
| --- | ---: | --- |
| Mainnet | 970,892 | 2027-05-15 12:00 UTC (`1810382400`) |
| Chipnet | 325,627 | 2027-11-15 12:00 UTC (`1826280000`) |

The runtime validates headers and selects the greatest-work admitted branch from its bundled checkpoint. It scans complete blocks from the wallet's saved starting point. A new guided Mainnet wallet can connect to a discovered public peer, use an explicitly selected node, or start offline. New connected guided wallets and dedicated wallets that opt in can start the body scan at a verified live block. The checkpoint remains the default starting point for historical scans. This wallet scanner checks contextual headers and complete-block integrity within the supported rules. It does not establish global tip selection or full script consensus validation. Reaching a profile cutoff requires reviewed support for the later rule interval. [Chain profile](ChainProfile.md) · [Block coverage](Synchronization.md)

On each Chipnet branch, the first block whose own 11-header median time reaches `1794744000` is the last 600-tick block. Its descendants use the 60-tick schedule. Admission stops when a candidate's parent median time is at least `1826280000`. Header validation uses the candidate's branch. Scanning and next-block maturity use the selected branch. Public-peer validation and independent deployment acceptance require separate evidence. [Supported rule intervals](ChainProfile.md#bounded-rule-interval)

Spend readiness requires complete coverage, intact authority history, eligible mature non-token value, an enabled wallet with no spending gate, healthy local time and current selected-peer evidence. The terminal peer observation expires after 60 seconds, and the selected tip timestamp must be within two hours of accepted local time. Restart requires new live evidence. Historical accounting can remain available while spending is unavailable. [Synchronization contract](Synchronization.md#first-profile-clock-and-freshness)

The wallet snapshot payload is bounded to 64 MiB. The contextual graph retains at most 65,536 descendants. Capacity refusals preserve retained payment identities and liabilities. The separate durable watch service has its own ceilings of 2,048 selected descendants, 4,096 graph descendants, 8,192 retained scan records, 128 MiB of committed log and 16,384 log records. [Wallet format](WalletFormat.md#snapshot-plaintext-schema) · [Chain store](ChainProfile.md#implemented-work-branch-selection-and-contextual-store) · [Watch limits](WatchOnly.md#durable-limits)

## Acceptance before 1.0

- Verify the exact candidate with locked offline builds and tests, dependency inspection, owning approval and replay checks, and matched native macOS runtime measurements.
- Qualify public acquisition of the exact macOS release with publisher authentication and Gatekeeper enabled. Rehearse installation and setup with an owner following the shipped instructions unaided. [Installation and distribution](Install.md#install-from-the-repository-url)
- Qualify the exact supported macOS deployment for entropy, custody, lifecycle and storage, including actual sleep and wake. Review cryptography, secret handling and supported-target side channels independently. A Linux or spare-Mac run requires evidence for its own selected host.
- Qualify an independent MCP host for negotiation, tool discovery, authentication, owner controls and reconnect, using its actual installation and configuration.
- Check the supported chain interval before bounded public read-only and non-value network qualification. Establish independent peer acceptance and confirmed accounting before evaluating real-value use.
- Review those results and make a separate version and publication decision.

Public download, unaided owner setup, independent host, external security and public-network qualification remain deferred. Use the [runtime acceptance contract](AgentRuntime.md#acceptance-before-a-spend-capable-release) for the detailed gates.
