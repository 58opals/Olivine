# Use Olivine from an MCP client

Olivine connects an MCP client to one dedicated Bitcoin Cash wallet. Run the wallet authority in its own foreground process and give the client a scoped integration credential. The separate owner CLI controls unlocking, exact-payment approval, revocation and shutdown. The local software custody boundary trusts the OS and processes running as the same user. [Operating profile and qualification](Product.md)

For a first connection on macOS, follow the packaged install guide. It issues an account-scoped inspection and receive grant and prints the launch command and arguments. A named client can explicitly enroll for payments under the owner-approval policy. Configure the printed command and argument array as a local stdio server in your MCP host. The bridge reads its credential under the same macOS account as the authority. [Install and set up Olivine](Install.md) · [Check your connection and coverage](#inspect-status-and-coverage) · [Request a receive address](#request-a-receive-address)

## Understand connection and wallet state

| Observation | Next action |
| --- | --- |
| The client can list tools | The catalogue may be cached. Call `list_wallets` and require a successful authenticated response before relying on wallet access. |
| The host reports `Transport closed` | Refresh the host's MCP connection, then check `list_wallets` again. Preserve any outstanding request for exact replay. |
| Owner status is locked or unlocking | Unlock in the owner terminal or wait for reconciliation to finish. Then retry the read. Guided wallets use `setup status` and `setup unlock`. |
| A synchronization operation is `queued` or `running` | Retain its operation ID and poll `get_operation`. Use `get_sync_status` to check selected and scanned tips, coverage and blockers. A scoped inspection and receive grant leaves synchronization to the owner. |
| `view.spend_ready` is true | Check the grant and account policy before preparing a payment. Treat a null amount as unavailable and historical accounting as of its reported observation. |
| `pendingApproval` with `approvalNeeded` | Retain the operation ID. The owner can also find it with `setup payments`, then inspect the exact preview in the owner Terminal before deciding. |
| Olivine returns structured `unavailable` | The response reached the client through the bridge. Ask the owner to check authority and grant status. A stopped or locked authority, missing credential, or revoked integration can give the same response. |
| The owner reports a revoked grant | Disconnect the client. If the owner intends to restore access, enroll a new named client and replace the launch configuration. |
| Startup reports stale endpoints | Stop the authority if it is running, then use the supported endpoint recovery command and restart locked. [Endpoint recovery](Runtime.md#explicit-stale-endpoint-recovery) |
| A request reports `recoveryRequired` | Ask the owner to inspect the wallet and preserve the original state and payment records. [Final checkpoint recovery](Install.md#recover-a-wallet-from-a-final-checkpoint) · [Restricted package recovery](Install.md#export-and-restore-a-restricted-recovery-package) |

## Choose and retain request keys

In the owner Terminal, use the installed executable to generate a key for each new intention. It prints 64 lowercase hexadecimal characters from the operating system’s secure randomness. Generating a key does not contact the wallet.

```zsh
REQUEST_KEY=$("$OLIVINE" request-key)
```

Save the method and all arguments, including the generated `request_key`, before sending. Replace the key placeholder in each example with the saved key for that intention. A human-readable key, uppercase hex, or the wrong length is invalid and fails MCP parameter validation before dispatch.

If the reply is lost or its outcome is uncertain, reuse the original method, key and payload. If the operation ID is known, read it with `get_operation`. Otherwise, the originating integration can use `get_operation` with the wallet ID, original `effect_kind` and original `request_key`. Keep any returned operation ID. Use a new key only for a new intention.

## Advanced setup for a directly managed authority

Use these instructions if you manage the wallet layout, contextual headers and credential delivery directly. A guided installation already created the layout and can continue with the status examples. [Inspect status and coverage](#inspect-status-and-coverage)

Use native Apple silicon and local APFS. Build Olivine and follow the [macOS wallet setup](Runtime.md#run-the-wallet-on-macos) to create a fresh wallet with protected FIFO input. Use the absolute executable path in `OLIVINE` and the same `PROFILE` and `STATE_DIR` in every command. Set `PEER` to the explicitly selected numeric IP address and port for that profile.

Set `CONTEXT` to a regular file containing the eleven authenticated context headers in hexadecimal, oldest first. Use the matching [mainnet](../tests/fixtures/mainnet-970882-970892.headers.hex) or [Chipnet](../tests/fixtures/chipnet-325617-325627.headers.hex) context. Set `CHAIN_STORE` to a new file path under an existing owner-controlled directory. Initialize the store once, then use it for subsequent starts. [Checkpoint and supported rule interval](ChainProfile.md)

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

The bridge advertises twelve tools. Each admitted tool call uses a fresh authenticated exchange with the authority. Discovery verifies the protocol and catalogue. A successful call verifies that the configured integration can perform that request under current authority. [MCP framing and error contract](LocalProtocol.md#mcp-2025-11-25-profile)

## Inspect status and coverage

Use `list_wallets` with empty arguments, then `list_accounts` with the wallet ID. A successful authenticated call verifies that the integration can read the wallet. Use `get_sync_status` and `get_balance` with both wallet and account IDs. For example, send the following call after replacing the identifiers.

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_sync_status","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>"}}}
```

Check `structuredContent.ok` and read the successful result from `structuredContent.data`. Check the selected and scanned tips, `view.scan_complete`, `view.spend_ready` and any blocker. In a guided installation, the owner can check this evidence and the selected client’s permissions with `setup status`. Historical or incomplete coverage can leave amounts unavailable and spending blocked. The separate [watch-only service](WatchOnly.md) is for historical reads. [Owner status and synchronization](Install.md#inspect-owner-status) · [Tool arguments and public results](LocalProtocol.md#agent-method-catalogue)

## Request a receive address

Use a client with receive permission. Generate and save a new request key with `olivine request-key`, then fill in the request with that key and the wallet and account IDs from authenticated reads. For a disposable offline exercise, leave the wallet unfunded.

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_receive_request","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>","request_key":"<generated-64-character-key>"}}}
```

On success, retain the operation ID and the CashAddr in the result. To verify replay, repeat `create_receive_request` with the same argument values, including the original key. Use a fresh JSON-RPC correlation ID. The same operation ID and address should return. For a new address intention, generate a new request key.

## Request and approve a payment

Proceed only with eligible confirmed BCH and a spend-ready view. Fresh wallets start with `approvalRequired`. For guided setup, enroll an explicit named client with `setup connect --scope payments` while that policy is active. It grants reads, receive requests, preparation, submission requests and cancellation. The owner controls payment decisions and the policy. [Guided enrollment](Install.md#connect-a-client-for-owner-approved-payments)

Call `prepare_payment` with the wallet and account IDs, a new request key, the recipient CashAddr and the amount as a decimal satoshi string. In this template, substitute the saved lowercase hex key for `<generated-64-character-key>` and replace the other placeholders before sending.

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prepare_payment","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>","request_key":"<generated-64-character-key>","recipient":"<recipient-cashaddr>","amount_sat":"1000"}}}
```

Keep the preview and operation ID from the prepare response. Call `submit_payment` with the wallet ID, that operation ID and a new submit request key. Under `approvalRequired`, successful submission intent returns the same operation as `pendingApproval` with `approvalNeeded`. The intention remains unsigned until the authority admits exact owner approval and separately rechecks signing prerequisites.

```json
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"submit_payment","arguments":{"wallet_id":"<wallet-id>","operation_id":"<operation-id>","request_key":"<generated-64-character-submit-key>"}}}
```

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

When a stdio bridge exits, its host must launch a new process and initialize a new session. A host can show cached tools during a transport failure. Use the host's connection controls to replace the exited bridge, then verify with `list_wallets`. A structured Olivine refusal shows that the bridge responded. Ask the owner to run `setup status` for the selected client and check the authority and grant before replaying. [Owner startup and recovery](Runtime.md#explicit-stale-endpoint-recovery)

Once access works, look up or replay the saved request. An equal replay resolves the original operation. Changing its bound payload with the same key conflicts. A new MCP correlation ID is fine.

For guided setup, revoke from the unlocked owner Terminal with `setup revoke --directory "$WALLET_DIR"` and add `--client NAME` for a named client. With an advanced runtime layout, use the integration ID and a new revocation request key. Successful revocation prevents later handoff under that grant. Any already admitted liability remains subject to reconciliation. The owner can find it with `setup payments` and inspect it by operation ID.

```sh
olivine_owner --method revoke_integration \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"integration_id\":\"$INTEGRATION_ID\",\"request_key\":\"$REVOKE_KEY\"}"
```

End the client bridge by closing its input. Run `setup stop --directory "$WALLET_DIR"` for a guided layout or owner shutdown for an advanced layout, then wait for the foreground process to exit.

```sh
olivine_owner --method shutdown
```

An intact authority restart begins locked. A live bridge can deliver a structured refusal while the authority is locked. After unlock, the authority reconciles retained operations before admitting integration calls. Provably unsubmitted preparations can close during restart, and admitted liabilities and counters persist. [Runtime lifecycle](Runtime.md#process-lifecycle)

## Reproduce the local checks

From the Olivine checkout, build the executable before the process tests.

```sh
cargo build --locked --offline
cargo test --locked --offline --test runtime_cli chain_store::
cargo test --locked --offline --test runtime_cli mcp::
```

The executable tests use disposable fixture authority and local sockets. They exercise initialization, discovery, authentication, tool calls and errors, bridge disconnect and replay, and authority restart. Historical fixtures give evidence of actual-time readiness refusal. Positive payment approval and relay semantics use separate controlled-time tests with loopback peers. [Evidence and deferred qualification](Product.md#capability-and-maturity)
