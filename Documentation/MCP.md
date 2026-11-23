# Use Olivine from an MCP client

Olivine connects a compatible local stdio MCP client to one dedicated Bitcoin Cash wallet. A separate authority process owns the wallet. The client uses a scoped integration credential. The owner CLI controls unlocking, payment mode, exact-payment approval, revocation and shutdown. The local software custody boundary trusts the OS and processes running as the same user. [Operating profile and qualification](Product.md)

For a first connection, use guided setup on macOS or the Linux source build. Onboarding prepares inspection and receive access and prints how to connect your host. [macOS installation](Install.md#install-and-connect-to-a-local-host) · [Linux development setup](../README.md#try-the-linux-development-build) · [Check your connection and coverage](#inspect-status-and-coverage) · [Request a receive address](#request-a-receive-address)

## Register a local MCP host

Choose a host that can launch a local stdio process on the same computer and under the same OS account as the authority. Apply the connection in the intended host configuration scope. For a new receive connection, use the path from `setup onboard`. For an existing receive or payment grant, run `setup launcher --client NAME` for the same wallet to print its absolute launcher path. On Linux, also supply the wallet's `--directory`. The command prepares only the launcher. It uses the existing grant and leaves enrollment, unlock and wallet mode to the separate owner commands. Keep the generated launcher in place. A side-by-side update uses a new path. [Managed updates](Install.md#managed-updates-and-removal)

Add a server with an available name and **STDIO** transport. Paste the full printed path into **Command to launch** without quotes. Leave arguments, environment variables, environment passthrough and working directory blank. Reuse an enabled entry only if it points to the exact launcher, with no extra arguments, overrides or unexpected tool restrictions. If the name is taken by a different entry, leave it in place and choose another name. Saving an entry may not change a running connection; use the host's reconnect or restart controls if needed.

**Explicit launch configuration.** Existing callers can continue to use the command and argument array returned by `setup connect` or the original `launcher` field from `setup prepare`. The bridge reads its protected credential. Keep the credential, owner bootstrap and passphrase out of host settings.

Verify live access in the intended connection. Ask the host to list Olivine wallets and accounts, then compare the wallet and account IDs with those printed by onboarding or owner `setup status`, or with `expected_identity` from `setup prepare`. When the host exposes `initialize`, compare `serverInfo.version` with `--version` from the verified executable. Use `get_sync_status` and `get_balance` for coverage and funds. A fresh offline wallet has incomplete coverage, unavailable balances and blocked spending. [Check coverage and balances](#inspect-status-and-coverage)

## Understand connection and wallet state

| Observation | Next action |
| --- | --- |
| The client can list tools | The catalogue may be cached. Call `list_wallets` and require a successful authenticated response before relying on wallet access. |
| The host reports `Transport closed` | Use the host's connection controls to replace the bridge, then check `list_wallets`. Preserve any outstanding request for exact replay. |
| The bridge reports an older version after you updated the host entry | Stop the existing bridge session in the host. Start a new bridge with the verified launch command and check its initialize response. [Identify the responding bridge](#identify-the-responding-bridge) |
| Owner status is locked or unlocking | For a guided receive client, use `setup onboard` privately in Terminal with the same wallet and client. To unlock without enrolling a receive client, use `setup authorize` there. If unlocking is in progress, recheck `setup status` after reconciliation. Then retry the read. |
| A call fails after the Mac wakes | Check owner `setup status`. If the authority cannot accept the clock, use the orderly restart procedure. [Clock and wake recovery](Install.md#restart-if-clock-is-unavailable-after-wake) |
| A synchronization operation is `queued` or `running` | Retain its operation ID and poll `get_operation`. Use `get_sync_status` to check selected and scanned tips, coverage and blockers. A scoped inspection and receive grant leaves synchronization to the owner. |
| `view.spend_ready` is true | Check the grant and account policy before preparing a payment. Treat a null amount as unavailable and historical accounting as of its reported observation. |
| `pendingApproval` with `approvalNeeded` | Retain the operation ID. The owner can also find it with `setup payments`, then inspect the exact preview in the owner Terminal before deciding. |
| Olivine returns structured `unavailable` | The response reached the client through the bridge. Ask the owner to check authority and grant status. A stopped or locked authority, missing credential, or revoked integration can give the same response. |
| The owner reports a revoked grant | Disconnect the client. If the owner intends to restore access, enroll a new named client and replace the launch configuration. |
| Startup reports stale endpoints | Confirm the authority has stopped, then use the supported endpoint recovery command and restart locked. [Endpoint recovery](Runtime.md#explicit-stale-endpoint-recovery) |
| A request reports `recoveryRequired` | Ask the owner to inspect the wallet and preserve the original state and payment records. [Final checkpoint recovery](Install.md#recover-a-wallet-from-a-final-checkpoint) · [Restricted package recovery](Install.md#export-and-restore-a-restricted-recovery-package) |

## Identify the responding bridge

On a new connection, the bridge reports its own version in the `initialize` response’s `serverInfo.version`. Read this from the session you want to check if your host exposes it. A host can retain the old bridge after its launch configuration changes. When the response is unavailable, treat the running bridge version as unknown.

Compare the responding bridge version with `--version` from the intended executable. Different builds can report the same runtime version. After an update, end the old host connection, launch and initialize a new bridge with the verified command and argument array, and check its initialize response. If the host retains its previous launch configuration for the session, save and enable the verified entry and open a fresh session. Run owner `setup status` to check the serving authority's version separately. Verify access with `list_wallets` before replaying an outstanding request. [Managed updates](Install.md#managed-updates-and-removal)

## Choose and retain request keys

In the owner Terminal, use the installed executable to generate a key for each new intention. It prints 64 lowercase hexadecimal characters from the operating system’s secure randomness. Generating a key does not contact the wallet.

```zsh
REQUEST_KEY=$("$OLIVINE" request-key)
```

Save the method and all arguments, including the generated `request_key`, before sending. Replace the key placeholder in each example with the saved key for that intention. A human-readable key, uppercase hex, or the wrong length is invalid and fails MCP parameter validation before dispatch.

If the reply is lost or its outcome is uncertain, reuse the original method, key and payload. If the operation ID is known, read it with `get_operation`. Otherwise, the originating integration can use `get_operation` with the wallet ID, original `effect_kind` and original `request_key`. Keep any returned operation ID. Use a new key only for a new intention.

## Advanced foreground setup

Use these instructions if you manage the wallet layout, contextual headers and credential delivery directly. A guided installation already created the layout and can continue with the status examples. [Inspect status and coverage](#inspect-status-and-coverage)

Use native Apple silicon and local APFS. Use the installed executable and follow the [advanced macOS wallet setup](Runtime.md#run-the-wallet-on-macos) to create a fresh wallet with protected FIFO input. Use the absolute executable path in `OLIVINE` and the same `PROFILE` and `STATE_DIR` in every command. Set `PEER` to the explicitly selected numeric IP address and port for that profile.

Set `CONTEXT` to a regular file containing the eleven authenticated context headers in hexadecimal, oldest first. The source checkout has the matching [mainnet](../tests/fixtures/mainnet-970882-970892.headers.hex) and [Chipnet](../tests/fixtures/chipnet-325617-325627.headers.hex) contexts. Guided `setup init` and `setup serve` use embedded headers from the packaged executable. Set `CHAIN_STORE` to a new file path under an existing owner-controlled directory. Initialize the store once, then use it for subsequent starts. [Checkpoint and supported rule interval](ChainProfile.md)

```sh
"$OLIVINE" runtime initialize-chain-store --profile "$PROFILE" \
  --chain-store "$CHAIN_STORE" --context "$CONTEXT"
"$OLIVINE" runtime serve --profile "$PROFILE" --state-dir "$STATE_DIR" \
  --peer "$PEER" --chain-store "$CHAIN_STORE" --context "$CONTEXT"
```

Unlock in the owner terminal using the original FIFO input. Take `WALLET_ID` and `RECOVERY_GENERATION` from the authenticated `unlocked` status. If the unlock response was lost, use `runtime inspect-owner`. Define the owner command for this session and read the account ID from its response.

```sh
olivine_owner() {
  "$OLIVINE" runtime owner --profile "$PROFILE" --state-dir "$STATE_DIR" \
    --wallet-id "$WALLET_ID" --recovery-generation "$RECOVERY_GENERATION" "$@"
}
olivine_owner --method get_allocation_frontiers \
  --params "{\"wallet_id\":\"$WALLET_ID\"}"
```

## Advanced integration enrollment

Set `ACCOUNT_ID` from the owner response and `NETWORK` to the JSON integer `1` for mainnet or `2` for Chipnet. Generate and retain `ENROLL_KEY` for this enrollment as described above, and set `EXPIRES_AT` to a future Unix timestamp in seconds. The credential directory must already exist with mode 0700 outside the state directory. Choose a new credential filename in it. This example grants reads, payment preparation and submission requests. [Grant and credential contract](Runtime.md#protected-integration-credential-output)

```sh
olivine_owner --method enroll_integration \
  --credential-dir "$CREDENTIAL_DIR" --credential-name "$CREDENTIAL_NAME" \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"account_id\":\"$ACCOUNT_ID\",\"network\":$NETWORK,\"capabilities\":[\"read\",\"prepare\",\"submit\"],\"expires_at\":\"$EXPIRES_AT\",\"request_key\":\"$ENROLL_KEY\"}"
```

The response reports the integration ID and credential generation. The guided `setup mcp` route reads the protected key file directly. For the advanced `runtime mcp` route below, a trusted launcher must provide `OLIVINE_INTEGRATION_ID`, `OLIVINE_CREDENTIAL_GENERATION` and `OLIVINE_CREDENTIAL_KEY` in its process environment. The key is the 32 raw bytes from the 0600 credential file encoded as lowercase hex. Keep the key, owner bootstrap and passphrase out of project configuration, prompts, tool arguments and logs.

This launcher fragment shows the executable and arguments for advanced MCP stdio. Replace the path and identity placeholders and arrange protected environment delivery separately. The client starts the bridge while the authority is running.

```json
{
  "command": "/absolute/path/to/olivine",
  "args": [
    "runtime", "mcp", "--profile", "chipnet",
    "--state-dir", "/absolute/path/to/wallet-state",
    "--wallet-id", "<wallet-id>",
    "--recovery-generation", "<recovery-generation>"
  ]
}
```

For a direct stdio client, send one LF-terminated JSON object at a time. Wait for the `initialize` reply before sending `notifications/initialized` and `tools/list`.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local-client","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

The bridge advertises thirteen tools. Each admitted tool call uses a fresh authenticated exchange with the authority. Discovery verifies the protocol and catalogue. A successful call verifies that the configured integration can perform that request under current authority. [MCP framing and error contract](LocalProtocol.md#mcp-2025-11-25-profile)

## Inspect status and coverage

Use your host’s tool interface, or ask it to make the following tool calls in order. Use the identifiers from each successful reply in the next call.

1. Call `list_wallets` with no arguments. Save the returned `wallet_id`. A successful read verifies that the integration can access the wallet through the host.
2. Call `list_accounts` with that `wallet_id`. Save the returned `account_id`.
3. Call `get_sync_status` and `get_balance` with those two IDs. Check the selected and scanned tips, whether the scan is complete, and any spending blocker. A fresh wallet in the offline exercise is expected to have incomplete coverage and blocked spending.

In a guided installation, the owner can check this evidence and the selected client’s permissions with `setup status`. Historical or incomplete coverage can leave amounts unavailable and spending blocked. The separate watch-only service is for historical reads. [Owner status and synchronization](Install.md#inspect-owner-status) · [Tool arguments and public results](LocalProtocol.md#agent-method-catalogue) · [Watch-only service](WatchOnly.md)

If a synchronization operation or `get_sync_status` view reports blocker `unsupportedData`, record the operation ID if present and check the selected profile and peer with the owner. The blocker can indicate an unsupported rule boundary or unsupported data. Existing authenticated historical reads and retained operation lookups remain available under their usual checks. Keep the wallet, header store and outstanding request keys. To continue past a profile rule boundary, use a reviewed compatible build that supports the selected network’s rules and follow the owner update procedure. [Supported rule interval](ChainProfile.md#bounded-rule-interval) · [Update the executable](Install.md#update-the-executable)

## Request a receive address

Use a client with receive permission. Generate and save a new request key with `olivine request-key`. Ask the host to call `create_receive_request` with the `wallet_id` and `account_id` from authenticated reads and that exact `request_key`. For a disposable offline exercise, leave the wallet unfunded.

On success, retain the operation ID and CashAddr from the result. To verify replay, ask the host to repeat `create_receive_request` with the same three values, including the original key. The same operation ID and address should return. Generate a new key when you intend to allocate another address.

## Request and approve a payment

Proceed only with eligible confirmed BCH and a spend-ready view. Fresh wallets start with `approvalRequired`. Enroll a named client with `setup connect --scope payments` while that policy is active, then use `setup launcher --client NAME` to get its host command. The grant permits reads, receive requests, preparation, submission requests and cancellation. The owner controls payment decisions and the policy. [Guided enrollment](Install.md#connect-a-client-for-owner-approved-payments)

If the owner explicitly enables [Yolo Mode](Install.md#enable-yolo-mode-for-a-dedicated-wallet) for a dedicated wallet and grants payment access, the same tools prepare and submit without an Olivine per-payment decision. The host can still require its own tool approvals. The mode governs the whole wallet, including existing payment grants. Use `list_accounts` to inspect the current policy (`approvalRequired` or `autonomous`); the integration cannot change it. In either mode, handoff is not confirmation. Use `get_operation` to follow the retained result.

Call `prepare_payment` through the host. Supply `wallet_id`, `account_id`, a new saved `request_key`, the recipient CashAddr in `recipient`, and the amount in `amount_sat` as a decimal string of satoshis.

Keep the preview and operation ID from the prepare response. Call `submit_payment` with the wallet ID, that operation ID and a new submit request key. In Yolo Mode a valid submission can proceed to signing and relay without a separate owner decision; track it with `get_operation`. Under Owner Approval, successful submission intent returns the same operation as `pendingApproval` with `approvalNeeded`. The intention remains unsigned until the authority admits exact owner approval and separately rechecks signing prerequisites.

To present the decision without owner terminal commands, a trusted local launcher opens the [owner browser review](Payments.md#review-in-a-local-browser) on the wallet computer. A client that needs a replacement for an expired preview must first reconcile the original operation. Present every new preview separately for owner review.

### Decide a payment in Owner Approval

In the owner Terminal, find the retained operation. The list includes pending approvals and admitted payments awaiting reconciliation. Set `OPERATION_ID` to the chosen ID and read its exact record from the authenticated authority. For a pending approval, verify the recipient, amount, fee and original expiry before making a decision.

```sh
"$OLIVINE" setup payments --directory "$WALLET_DIR"
```

```sh
"$OLIVINE" setup payment --directory "$WALLET_DIR" --operation-id "$OPERATION_ID"
```

Set `PREVIEW_DIGEST` to the digest from that owner review. Generate and save a separate `DECISION_KEY` for the decision, along with the chosen command, operation ID and preview digest. The command checks the exact preview again and binds the decision to its policy revision and recovery generation.

```sh
DECISION_KEY=$("$OLIVINE" request-key)
```

```sh
"$OLIVINE" setup approve-payment --directory "$WALLET_DIR" \
  --operation-id "$OPERATION_ID" --preview-digest "$PREVIEW_DIGEST" --request-key "$DECISION_KEY"
```

To reject, use `setup reject-payment` with the reviewed operation and digest and a request key for that rejection. If a decision reply is lost, inspect the same operation first. If you repeat the decision, use the same command, operation ID, preview digest and decision key. For an advanced runtime layout, use the pinned owner `get_operation`, `approve_payment` and `reject_payment` methods. [Exact approval contract](Payments.md#exact-owner-approval-and-rejection)

Approval authorizes this payment's bounded ordinary relay under current conditions. Signing and admission remain separately guarded. After admission, a rejection can leave liability held while the authority reconciles. Track the same operation until validated chain accounting establishes confirmation or conflict. [Payment states and confirmation](Payments.md)

## Reconnect, revoke and stop

When a stdio bridge exits, its host must launch a new process and initialize a new session. A host can show cached tools during a transport failure. Use the host's connection controls to replace the exited bridge, then verify with `list_wallets`. A structured Olivine refusal shows that the bridge responded. Ask the owner to run `setup status` for the selected client and check the authority and grant before replaying. [Stop, restart and reconnect](Install.md#stop-restart-and-reconnect)

After sleep, a still-running authority may refuse client authentication because it cannot accept the clock. The bridge can return `unavailable` in that case. Use owner status and follow the orderly restart guide if needed. Keep the existing bridge if it still responds and its version is the one you intend to use. A live bridge can authenticate new calls after the authority restarts and unlocks, subject to the grant and current checks. Verify with `list_wallets`. [Clock and wake recovery](Install.md#restart-if-clock-is-unavailable-after-wake)

Once access works, look up or replay the saved request. An equal replay resolves the original operation. Changing its bound payload with the same key conflicts. A new MCP correlation ID is fine.

For guided setup, revoke from the unlocked owner Terminal with `setup revoke --directory "$WALLET_DIR"` and add `--client NAME` for a named client. In the offline exercise, revoke while the bridge is connected, then check that `list_wallets` returns `unavailable` before closing the bridge. With an advanced runtime layout, use the integration ID and a new revocation request key. Successful revocation prevents later handoff under that grant. Any already admitted liability remains subject to reconciliation. The owner can find it with `setup payments` and inspect it by operation ID.

```sh
olivine_owner --method revoke_integration \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"integration_id\":\"$INTEGRATION_ID\",\"request_key\":\"$REVOKE_KEY\"}"
```

End the client bridge by closing its input or disabling its connection in the host. For a guided wallet, run `setup stop --directory "$WALLET_DIR"` and wait for `setup status` to report offline. If you launched `setup serve` explicitly, wait for its Terminal to return to the prompt as well. For an advanced `runtime serve` layout, request owner shutdown and wait for the foreground process to exit. [Stop, restart and reconnect](Install.md#stop-restart-and-reconnect)

```sh
olivine_owner --method shutdown
```

An intact authority restart begins locked. A live bridge can deliver a structured refusal while the authority is locked. After unlock, the authority reconciles retained operations before admitting integration calls. Provably unsubmitted preparations can close during restart, and admitted liabilities and counters persist. [Runtime lifecycle](Runtime.md#process-lifecycle)

## Direct stdio call examples

Use JSON-RPC only if you are driving the bridge directly. Initialize the session first. Then send one LF-terminated JSON request per call, replacing the placeholders with authenticated IDs and the saved key. Use a new JSON-RPC correlation ID for a replay and keep the business request key and arguments unchanged.

```jsonl
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_sync_status","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_receive_request","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>","request_key":"<saved-64-character-receive-key>"}}}
```

A successful response has `structuredContent.ok` set to true and the result in `structuredContent.data`. Check `view.scan_complete`, `view.spend_ready` and `view.blocker` in the synchronization result. [MCP framing and error contract](LocalProtocol.md#mcp-2025-11-25-profile)

## Follow incoming payments

An unlocked authority with a configured peer monitors incoming BCH while clients are disconnected. Create a receive request and keep its operation ID. The normal `read` and `receive` grant is sufficient. The owner can see the same payment from a terminal on macOS or Linux.

```sh
olivine setup receipts --directory "$WALLET_DIR" --follow --receive-operation-id "$OPERATION_ID"
```

Omit `--receive-operation-id` to view all incoming outputs, or omit `--follow` for a one-time snapshot. Ctrl-C closes the viewer. The view reports verified and scanned heights, the last successful peer check, and known observation gaps. An offline peer can leave recent unconfirmed payments unseen. Verified blocks can supply the first evidence of a deposit.

In [Chipnet receive-directory mode](Synchronization.md#confirmed-blocks-from-a-local-directory), both views show the same verified receipts with confirmed-only coverage. MCP adds `monitor.source: "directory"`. For that source, `monitor.peer` carries the directory availability and `last_checked_utc` reports the last completed directory check in the current unlock session.

The HTTPS sources for [Mainnet](Synchronization.md#mainnet-over-https) and [Chipnet](Synchronization.md#chipnet-over-https) report `monitor.source: "https"`, source availability in `monitor.peer`, and the last successful live check in `last_checked_utc`. The same terminal follower and read-only MCP receipt tool report confirmed receipts. Unconfirmed observation has a gap in these modes.

Call `list_incoming_payments` with `wallet_id` and `account_id`. An optional `receive_operation_id` restricts the result to a request created under your grant. Unfiltered account reads include outputs received for other requests while withholding their private operation IDs. Each payment row includes `txid`, `output_index`, `amount_sat`, `revision`, `evidence`, `confirmations`, `token_bearing`, `receive_operation_id`, `block` and `competing_txid`. Amounts, indices, confirmation counts, revisions and block heights are decimal strings. Transaction and block hashes use conventional display order.

`unconfirmed` means Olivine received and matched a complete transaction. `confirmed` includes the verified block height and hash. `confirmationRemoved` means a reorganization removed the payment's confirmation. `conflicted` identifies evidence of a competing spend in a verified block. A `walletTransfer` change retires an earlier observation when verified input ownership identifies a wallet transfer. Unconfirmed observations contribute no spendable balance. Token-bearing output values are flagged and follow the established spend restrictions.

Start a snapshot with no `cursor`. Pass `next_cursor` as `cursor` while it is present. After the last page, save `change_position` and pass it as `cursor` on the next poll. Keep the original wallet, account and filter with the cursor. Process each page before saving its next position. The feed supplies the latest retained revision of each changed output. If the bridge returns `staleCursor`, repeat the snapshot. `feed_revision` is the account feed's current numeric revision. `change_position` is the opaque resume token. Use `get_sync_status` to check tip advancement for thresholds above one confirmation, then read a fresh receipt snapshot to recheck the count. A receipt revision changes when its evidence changes.

For optional notifications, discover `olivine://incoming-payments/{wallet_id}/{account_id}` through `resources/templates/list`. Use the instantiated URI with `resources/subscribe`. The bridge can send `notifications/resources/updated` with that URI and no receipt fields. Use it as a signal to poll the same tool. `resources/read` provides the account's first receipt page. Close the subscription with `resources/unsubscribe`. Lock, restart, expiry, revocation and loss of authenticated access end the subscription. Subscribe again after restoring eligible access. The page's opaque `subscription_scope` is used by the bridge to check whether its subscription still belongs to the current authorization. Save the polling position independently of notifications. [MCP resource subscriptions](https://modelcontextprotocol.io/specification/2025-11-25/server/resources#subscriptions)

The [example receipt consumer](../examples/incoming_payment_client.py) records one fulfillment intent for each confirmed output and commits the next polling position in the same local SQLite transaction. Give it a request operation ID and a private database path. Replays and duplicate notifications can trigger repeat reads while the output key keeps fulfillment idempotent.

```sh
python3 examples/incoming_payment_client.py --directory "$WALLET_DIR" \
  --wallet-id "$WALLET_ID" --account-id "$ACCOUNT_ID" \
  --receive-operation-id "$OPERATION_ID" --database "$PRIVATE_DB"
```

## Reproduce the local checks

From the Olivine checkout, build the executable before the process tests.

```sh
cargo build --locked --offline
cargo test --locked --offline --test runtime_cli chain_store::
cargo test --locked --offline --test runtime_cli mcp::
```

The executable tests use disposable fixture authority and local sockets. They exercise initialization, discovery, authentication, tool calls and errors, bridge disconnect and replay, and authority restart. Historical fixtures give evidence of actual-time readiness refusal. Positive payment approval and relay semantics use separate controlled-time tests with loopback peers. [Evidence and deferred qualification](Product.md#capability-and-maturity)
