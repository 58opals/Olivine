# Use Olivine from an MCP client

Olivine connects a compatible local stdio MCP client to one dedicated Bitcoin Cash wallet. A wallet authority owns the wallet. The usual setup runs it as a separate process and exposes owner controls for unlocking, payment mode, exact-payment approval, revocation and shutdown. A socket-free launcher owns its authority for the lifetime of one stdio process. The client uses a scoped integration credential in both modes. The local software custody boundary trusts the OS and processes running as the same user. [Operating profile and qualification](Product.md) · [Socket-free setup with a BCH peer](Install.md#run-a-dedicated-chipnet-wallet-over-stdio-and-a-bch-peer)

For a first connection, install a verified executable. Guided onboarding prepares inspection and receive access. Use `setup dedicated` for a new wallet that you explicitly intend one named client to spend from. [macOS installation](Install.md#install-and-connect-to-a-local-host) · [Verified Linux installation](Install.md#install-a-verified-linux-executable) · [Dedicated payment setup](Install.md#provision-a-dedicated-payment-wallet)

## Register a local MCP host

Choose a host that can launch a local stdio process on the same computer and under the same OS account as the authority. For new registrations, use the executable and arguments from `setup onboard`, `setup prepare`, `setup dedicated` or `setup connect`. To retrieve an enrolled client's connection, run `setup launcher --client NAME --format json` with the same wallet directory and source options if used. This reads the existing binding without enrolling a grant. [Managed updates](Install.md#managed-updates-and-removal)

For live Chipnet HTTPS over socket-free stdio, generate the launcher with the existing read-and-receive client, its private unlock FIFO and the selected HTTPS routes. [Connect the existing Chipnet client over HTTPS](Install.md#connect-the-existing-chipnet-client-over-https)

For Mainnet HTTPS over socket-free stdio, register the existing named client with its private unlock FIFO and the Mainnet read routes. The monitor reports confirmed receipts and verified coverage. Payment calls and first-funding readiness require a send-capable route. [Monitor a Mainnet wallet over socket-free HTTPS](Install.md#monitor-a-mainnet-wallet-over-socket-free-https)

Add a server with an available name and **STDIO** transport. Enter the returned command path without quotes and supply each argument as a separate value in order. Leave environment variables, environment passthrough and working directory blank. The host starts Olivine directly. Reuse an enabled entry only if its command and arguments match and its settings have no unexpected overrides or tool restrictions. If the name is taken by a different entry, leave it in place and choose another name. Use the host's reconnect or restart controls if saving an entry leaves the old process running.

**Command-only hosts.** For a socket-based registration, a host that accepts only a command path can use the text form of `setup launcher --client NAME`. Register the exact printed absolute path with no arguments. The entry links to the original native executable and reads its paired argument record from the private client directory. Keep that executable, link and record in place. Hosts can continue to use an existing pinned executable and argument array or saved launcher script. The bridge reads its protected credential locally. Keep the credential, owner bootstrap and passphrase out of host settings.

Verify live access in the intended connection. Call `list_wallets` and `list_accounts`, then compare the wallet and account IDs with `expected_identity` from `setup dedicated` or `setup prepare`, or with the IDs from onboarding or owner `setup status`. When the host exposes `initialize`, compare `serverInfo.version` with `--version` from the verified executable. Use `get_sync_status` and `get_balance` for coverage and funds. A fresh offline wallet has incomplete coverage, unavailable balances and blocked spending. [Check coverage and balances](#inspect-status-and-coverage)

## Use a delegated local registration

For the opt-in delegated local wallet, register the exact command and argument array returned by `setup launcher --directory "$WALLET_DIR" --client mcp --format json`. The connection pin is required and can be stored in the host entry. The bridge reads its integration credential from private local storage. Leave credentials, owner material, and environment overrides out of the registration. Concurrent clients under the same login use one writer. Access to the registration covers the eligible account for every participating client. A session or conversation identifier supplies no authorization. [Enroll and manage the delegated wallet](Install.md#opt-in-to-a-delegated-local-wallet)

Use `list_wallets` and `list_accounts` from the intended client to verify authenticated access to the selected wallet and account. For first funding, use `request_funding_address` and retain the request and operation ID. On this registration it resolves the original receive reservation. A `fundingNotReady` result omits the address. The original reservation remains withheld from low-level receive replay and lookup until the funding checks pass. Keep the same request key after a lost reply. A successful identity check establishes connectivity. Independent chain and payment-route checks are required before funding.

For `prepare_payment`, save the recipient, amount, limits and generated `request_key` before sending. That original key identifies the preparation. When submitting or cancelling, provide the retained `operation_id`, the original preparation key as `intent_request_key`, and a separately generated `request_key` for the submit or cancel effect. For a payment lookup by operation ID, supply the preparation key as `intent_request_key`. A lookup by the original `prepare_payment` key uses that key directly. A lookup by a submit or cancel key also requires `intent_request_key`. Receive and synchronization lookups omit it. The tool schemas advertise these fields on both MCP protocol versions.

Use the exact method, operation, intent key and other arguments after a lost reply. A changed payload under the same effect key conflicts. A decision or reply associated with a different payment operation cannot authorize this one. Under `--review owner`, a submission request waits for an owner decision on the retained preview. In the owner terminal, use `setup local-enrollment-payment` with the operation ID, then `setup local-enrollment-approve` or `setup local-enrollment-reject` with that operation ID, the reviewed preview digest and a separately saved decision key. These owner commands take the raw vault password on a protected input pipe. A host confirmation alone supplies no Olivine owner approval. Under `--review full-delegation`, the local registration permits signing once the wallet's ordinary payment prerequisites pass.

After restart, inspect the original payment operation before attempting another payment. Unsubmitted work may have closed, and admitted or uncertain liabilities remain in the journal. After an executable upgrade, launch fresh stdio sessions using the original entry. Revocation or expiry prevents use from both existing and new clients. [Restart, revoke or upgrade](Install.md#restart-revoke-or-upgrade-a-delegated-wallet)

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

Send one call at a time on each stdio connection. If a call returns `busy`, give the bridge or wallet authority time to finish its current work and retry within a bounded deadline. Use a new JSON-RPC ID while retaining the original method, request key and arguments.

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

Send one LF-terminated JSON object per frame. An MCP `2026-07-28` client can discover the server first or call a method directly. Include the version and client capabilities in each request. Correlate replies by ID when calls overlap.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
```

A legacy `2025-11-25` client waits for the `initialize` reply before sending `notifications/initialized` and `tools/list`.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local-client","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

Both protocol versions advertise fourteen tool names. The registration selects the argument schemas, including the delegated local payment fields where applicable. Modern discovery and tool annotations describe capabilities. A successful wallet call depends on the current grant and a fresh authenticated exchange. [Legacy stdio](LocalProtocol.md#mcp-2025-11-25-profile) · [Modern stdio](LocalProtocol.md#mcp-2026-07-28-profile)

## Inspect status and coverage

Use your host’s tool interface, or ask it to make the following tool calls in order. Use the identifiers from each successful reply in the next call.

1. Call `list_wallets` with no arguments. Save the returned `wallet_id`. A successful read verifies that the integration can access the wallet through the host.
2. Call `list_accounts` with that `wallet_id`. Save the returned `account_id`.
3. Call `get_sync_status` and `get_balance` with those two IDs. Check the selected and scanned tips, whether the scan is complete, and any spending blocker. A fresh wallet in the offline exercise is expected to have incomplete coverage and blocked spending.

For a live round trip, check that the authority is using a send-capable route for the wallet’s network. Require a current, complete scan with matching selected and scanned tips before using the wallet as a live receiver. An unfunded wallet can be current with `view.spend_ready=false`, `view.blocker="insufficientFunds"` and a zero spendable balance. After the deposit confirms, check for `view.spend_ready=true` and enough eligible BCH for the proposed amount and fee. [Chipnet HTTPS chain and broadcast routes](Synchronization.md#chipnet-over-https)

In a guided installation, the owner can check this evidence and the selected client’s permissions with `setup status`. Historical or incomplete coverage can leave amounts unavailable and spending blocked. The separate watch-only service is for historical reads. [Owner status and synchronization](Install.md#inspect-owner-status) · [Tool arguments and public results](LocalProtocol.md#agent-method-catalogue) · [Watch-only service](WatchOnly.md)

If a synchronization operation or `get_sync_status` view reports blocker `unsupportedData`, record the operation ID if present and check the selected profile and peer with the owner. The blocker can indicate an unsupported rule boundary or unsupported data. Existing authenticated historical reads and retained operation lookups remain available under their usual checks. Keep the wallet, header store and outstanding request keys. To continue past a profile rule boundary, use a reviewed compatible build that supports the selected network’s rules and follow the owner update procedure. [Supported rule interval](ChainProfile.md#bounded-rule-interval) · [Update the executable](Install.md#update-the-executable)

## Request a receive address

For first funding, use a named payment client. Generate and save a request key with `olivine request-key`. Call `request_funding_address` with the authenticated `wallet_id`, `account_id` and that `request_key`. Save the returned `operation_id`. Olivine allocates the request once, even if the first reply is lost.

A `fundingNotReady` result includes a reason and omits the address. The wallet needs the paired owner's verified recovery evidence for this operation, a live payment route and monitor, and a current verified scan. The trusted owner-side setup verifies and retains the proof separately. The MCP call takes no backup, pairing files or recovery material. Keep using `request_funding_address` with the original key while pending and after reconnecting. [Retain paired owner recovery evidence](Install.md#check-a-previously-issued-funding-address)

A `fundingReady` result includes that operation's CashAddr and the selected tip. Match the tip against your independent mainnet observation before presenting the first funding address. A current empty wallet can report `spend_blocker` as `insufficientFunds` and still be ready to receive. [Corroborate a discovered Mainnet tip](Install.md#corroborate-a-discovered-mainnet-tip)

`create_receive_request` and `get_operation` remain available for low-level workflows and can return a CashAddr without the funding check. Use the qualified request for first funding, including retries. An offline exercise can check the pending reply without funding the wallet.

An owner can check the same first address from the existing dedicated Mainnet wallet in the [owner Terminal](Install.md#show-the-first-funding-address-in-the-owner-terminal).

### Exercise a receive-only client offline

Use a disposable, unfunded wallet for this exercise. Generate and retain a request key, then call `create_receive_request` with the authenticated wallet ID, account ID and key. This low-level tool returns a raw receive address and operation ID so you can compare them after replay. Use the same key to repeat the request. `get_operation` can also read the original result under the same grant. The address is for this offline exercise. First funding requires the qualified flow above.

## Request and approve a payment

Proceed only with eligible confirmed BCH and a spend-ready view. For Owner Approval (`approvalRequired`), enroll a named client with `setup connect --scope payments` while that policy is active and register the returned executable and arguments. The grant permits reads, receive requests, preparation, submission requests and cancellation. The owner controls payment decisions and the policy. [Guided enrollment](Install.md#connect-a-client-for-owner-approved-payments)

In Yolo Mode (`autonomous`), the same tools prepare and submit without an Olivine per-payment decision. This is the initial policy for `setup dedicated`. The mode governs the whole wallet, including existing payment grants. Use `list_accounts` to inspect the current policy. The integration can read the policy and the owner can change it. Use `get_operation` to follow the retained result through confirmed accounting. [Dedicated payment setup](Install.md#provision-a-dedicated-payment-wallet)

Call `prepare_payment` through the host. Supply `wallet_id`, `account_id`, a new saved `request_key`, the recipient CashAddr in `recipient`, and the amount in `amount_sat` as a decimal string of satoshis.

To cap the fee or the amount plus fee, supply `max_fee_sat` or `max_total_debit_sat` as a decimal string of satoshis. Both limits are inclusive and each is optional. Save their exact values with the request and replay the same fields after an interruption. Changing, adding or removing a limit under the same key returns `requestConflict`. If the quote exceeds a supplied limit, the wallet retains a `closedUnsubmitted` result with the `paymentLimitExceeded` blocker and no preview.

Keep the preview and operation ID from the prepare response. Under Owner Approval, call `submit_payment` with the wallet ID, that operation ID and a new submit request key. A successful submission intent returns the same operation as `pendingApproval` with `approvalNeeded`. The intention remains unsigned until the authority admits exact owner approval and separately rechecks signing prerequisites.

To present the decision without owner terminal commands, a trusted local launcher opens the [owner browser review](Payments.md#review-in-a-local-browser) on the wallet computer. A client that needs a replacement for an expired preview must first reconcile the original operation. Present every new preview separately for owner review.

### Review an autonomous payment in the host

If a trusted host enforces approval in its conversation, have the authenticated owner review the immutable preview before submitting. Present the network, recipient CashAddr, amount in satoshis, fee in satoshis, expiry, operation ID and preview digest. Bind the owner’s decision to that exact preview. That decision is enforced by the host. Olivine’s authenticated per-payment approval is available under Owner Approval.

After the host’s decision, recheck the exact retained operation and current policy. Use `submit_payment` with the original operation ID and one saved submit request key. For a lost or uncertain reply, reconnect to the same wallet and inspect the original operation with `get_operation`. Repeat only the original method, key and arguments if a retry is needed. Reconcile the original operation before preparing a replacement. A replacement preview needs its own approval. For a round trip, independently verify each transaction ID, expected output, amount, fee and confirmation on the selected network. [Choose and retain request keys](#choose-and-retain-request-keys)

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
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"request_funding_address","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>","request_key":"<saved-64-character-receive-key>"}}}
```

A successful response has `structuredContent.ok` set to true and the result in `structuredContent.data`. Check `view.scan_complete`, `view.spend_ready` and `view.blocker` in the synchronization result. [MCP framing and error contract](LocalProtocol.md#mcp-2025-11-25-profile)

`get_sync_status` can include `peer_error` in `structuredContent.data` alongside `view`. It gives a known failure reason for the selected native peer or HTTPS route. The owner’s `olivine setup status` displays known reasons in plain language. The field is optional and clears when the route recovers. The scan and spending-readiness fields retain their existing meanings. [Read reply fields and diagnostic codes](ProtocolRecords.md#public-projections-and-results)

## Follow incoming payments

An unlocked authority with a configured peer monitors incoming BCH while clients are disconnected. Create a receive request and keep its operation ID. The normal `read` and `receive` grant is sufficient. The owner can see the same payment from a terminal on macOS or Linux.

```sh
olivine setup receipts --directory "$WALLET_DIR" --follow --receive-operation-id "$OPERATION_ID"
```

Omit `--receive-operation-id` to view all incoming outputs, or omit `--follow` for a one-time snapshot. Ctrl-C closes the viewer. A temporary authority interruption displays a retry notice. The follower keeps its receipt position and displays fresh results only after another authenticated read succeeds. It exits if repeated reads remain unavailable. The view reports verified and scanned heights, the last successful peer check, and known observation gaps. An offline peer can leave recent unconfirmed payments unseen. Verified blocks can supply the first evidence of a deposit.

In [Chipnet receive-directory mode](Synchronization.md#confirmed-blocks-from-a-local-directory), both views show the same verified receipts with confirmed-only coverage. MCP adds `monitor.source: "directory"`. For that source, `monitor.peer` carries the directory availability and `last_checked_utc` reports the last completed directory check in the current unlock session.

The HTTPS sources for [Mainnet](Synchronization.md#mainnet-over-https) and [Chipnet](Synchronization.md#chipnet-over-https) report `monitor.source: "https"`, source availability in `monitor.peer`, and the last successful live check in `last_checked_utc`. The same terminal follower and read-only MCP receipt tool report confirmed receipts. Unconfirmed observation has a gap in these modes.

With explicit Mainnet HTTPS relay, `monitor.relay_reachable` separately reports whether a recent certificate-verified TLS handshake to the configured relay succeeded. A missing field supplies no relay evidence. The funding reply uses `payment_route: "https"` and includes the same relay flag when available. Chain freshness, scan completeness, payment grant and the retained owner recovery proof still have their own checks. The relay check sends no HTTP request or transaction. A successful handshake establishes transport reachability. Acceptance of a particular signed transaction is established during submission, and confirmation comes from a verified block.

Call `list_incoming_payments` with `wallet_id` and `account_id`. An optional `receive_operation_id` restricts the result to a request created under your grant. Unfiltered account reads include outputs received for other requests while withholding their private operation IDs. Each payment row includes `txid`, `output_index`, `amount_sat`, `revision`, `evidence`, `confirmations`, `token_bearing`, `receive_operation_id`, `block` and `competing_txid`. Amounts, indices, confirmation counts, revisions and block heights are decimal strings. Transaction and block hashes use conventional display order.

`unconfirmed` means Olivine received and matched a complete transaction. `confirmed` includes the verified block height and hash. `confirmationRemoved` means a reorganization removed the payment's confirmation. `conflicted` identifies evidence of a competing spend in a verified block. A `walletTransfer` change retires an earlier observation when verified input ownership identifies a wallet transfer. Unconfirmed observations contribute no spendable balance. Token-bearing output values are flagged and follow the established spend restrictions.

Start a snapshot with no `cursor`. Pass `next_cursor` as `cursor` while it is present. After the last page, save `change_position` and pass it as `cursor` on the next poll. Keep the original wallet, account and filter with the cursor. Process each page before saving its next position. The feed supplies the latest retained revision of each changed output. If the bridge returns `staleCursor`, repeat the snapshot. `feed_revision` is the account feed's current numeric revision. `change_position` is the opaque resume token. Use `get_sync_status` to check tip advancement for thresholds above one confirmation, then read a fresh receipt snapshot to recheck the count. A receipt revision changes when its evidence changes.

For a legacy connection advertising `resources.subscribe:true`, discover `olivine://incoming-payments/{wallet_id}/{account_id}` through `resources/templates/list` and subscribe to the instantiated URI. The update notification contains the URI and signals the client to poll. Close the subscription with `resources/unsubscribe`. Lock, restart, expiry, revocation and loss of authenticated access end the subscription. Modern and shared-platform connections use authenticated polling. Use `resources/read` for the first page and `list_incoming_payments` with the retained cursor for later pages or to resume. Save the polling position independently of notifications. [Legacy resource subscriptions](https://modelcontextprotocol.io/specification/2025-11-25/server/resources#subscriptions)

The installed `setup receipt-client` command demonstrates durable fulfillment over the same authenticated stdio connection. It records one intent per confirmed, non-token output and saves the matching polling position in the same local update. It queues intents for a separate fulfillment process to read. It never spends funds or performs fulfillment. The state includes the network, wallet, account and receive request.

```sh
olivine setup receipt-client --directory "$WALLET_DIR" \
  --wallet-id "$WALLET_ID" --account-id "$ACCOUNT_ID" \
  --receive-operation-id "$OPERATION_ID" --state "$PRIVATE_DIR/incoming.json" --new
```

Use an existing owner-only directory for the state file. Use `--new` only for a request with no previous fulfillment state. To resume, run the same command without `--new`. Add `--once` to process available pages and exit. If the wallet requires a socket-free launcher, supply the same unlock FIFO and chain-source arguments as that launcher. Use `--client` if the enrollment uses a name other than `mcp`. The command uses the enrollment's pinned executable and arguments and keeps the passphrase in the existing protected input path.

Repeated pages, a stale cursor and reconfirmation cannot queue the same outpoint twice in the same state file. An already recorded intent stays in the file after a chain reorganization. Check current confirmations before acting on an intent. If you used the former SQLite example, retain its database and any sidecars. The installed consumer refuses that database in place. Migration is unavailable, so keep its saved fulfillment state authoritative for those requests.

## Reproduce the local checks

From the Olivine checkout, build the executable before the process tests.

```sh
cargo build --locked --offline
cargo test --locked --offline --test runtime_cli chain_store::
cargo test --locked --offline --test runtime_cli mcp::
```

The executable tests use disposable fixture authority and local sockets. They exercise initialization, discovery, authentication, tool calls and errors, bridge disconnect and replay, and authority restart. Historical fixtures give evidence of actual-time readiness refusal. Positive payment approval and relay semantics use separate controlled-time tests with loopback peers. [Evidence and deferred qualification](Product.md#capability-and-maturity)
