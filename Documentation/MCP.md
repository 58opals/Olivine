# Use Olivine from an MCP client

Olivine connects an MCP client to one dedicated Bitcoin Cash wallet. Run the wallet authority in its own foreground process and give the client a scoped integration credential. The separate owner CLI controls unlocking, exact-payment approval, revocation and shutdown. The local software custody boundary trusts the OS and processes running as the same user. [Operating profile and qualification](Product.md)

## Start the wallet authority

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

## Enroll and connect an integration

Set `ACCOUNT_ID` from the owner response and `NETWORK` to the JSON integer `1` for mainnet or `2` for Chipnet. Use a new 64-character lowercase hexadecimal `ENROLL_KEY` as the request key and a future Unix timestamp in seconds for `EXPIRES_AT`. The credential directory must already exist with mode 0700 outside the state directory. Choose a new credential filename in it. This example grants reads, payment preparation and submission requests. [Grant and credential contract](Runtime.md#protected-integration-credential-output)

```sh
olivine_owner --method enroll_integration \
  --credential-dir "$CREDENTIAL_DIR" --credential-name "$CREDENTIAL_NAME" \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"account_id\":\"$ACCOUNT_ID\",\"network\":$NETWORK,\"capabilities\":[\"read\",\"prepare\",\"submit\"],\"expires_at\":\"$EXPIRES_AT\",\"request_key\":\"$ENROLL_KEY\"}"
```

The response reports the integration ID and credential generation. The 0600 credential file holds 32 raw bytes. Supply those bytes as 64 lowercase hexadecimal characters through the client's protected launcher configuration. Keep the credential, owner bootstrap file and passphrase out of prompts, tool arguments and logs.

This launcher fragment shows the executable, arguments and environment for MCP stdio. Replace the placeholders and supply the environment values using the client's protected configuration. The client starts the bridge while the authority is running.

```json
{
  "command": "/absolute/path/to/olivine",
  "args": [
    "runtime", "mcp", "--profile", "chipnet",
    "--state-dir", "/absolute/path/to/wallet-state",
    "--wallet-id", "<wallet-id>",
    "--recovery-generation", "<recovery-generation>"
  ],
  "env": {
    "OLIVINE_INTEGRATION_ID": "<integration-id>",
    "OLIVINE_CREDENTIAL_GENERATION": "<credential-generation>",
    "OLIVINE_CREDENTIAL_KEY": "<protected-lowercase-hex-key>"
  }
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

Use `list_wallets` with empty arguments, then `list_accounts` with the wallet ID. Use `get_sync_status` and `get_balance` with both wallet and account IDs. For example, send the following call after replacing the identifiers.

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_sync_status","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>"}}}
```

Check `structuredContent.ok` and read the successful result from `structuredContent.data`. Check the selected and scanned tips, `view.scan_complete`, `view.spend_ready` and any blocker. The owner can request `synchronize_account` through the owner CLI with both IDs and a fresh request key. Follow that operation using `get_operation` and check readiness again. Historical or incomplete coverage can leave amounts unavailable and spending blocked. The separate [watch-only service](WatchOnly.md) is for historical reads. [Tool arguments and public results](LocalProtocol.md#agent-method-catalogue)

## Request and approve a payment

Proceed only with eligible confirmed BCH and a spend-ready view. Fresh wallets start with `approvalRequired`. Call `prepare_payment` with the wallet and account IDs, a new request key, the recipient CashAddr and the amount as a decimal satoshi string.

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prepare_payment","arguments":{"wallet_id":"<wallet-id>","account_id":"<account-id>","request_key":"<prepare-key>","recipient":"<recipient-cashaddr>","amount_sat":"1000"}}}
```

Keep the preview and set `OPERATION_ID` from the prepare response. Call `submit_payment` with the wallet ID, that operation ID and a new submit request key. Under `approvalRequired`, successful submission intent returns the same operation as `pendingApproval` with `approvalNeeded`. The intention remains unsigned until the authority admits exact owner approval and separately rechecks signing prerequisites.

In the owner terminal, independently fetch the retained operation by ID. Verify its `pendingApproval` state and inspect the exact `preview.recipient`, `preview.amount_sat`, `preview.fee_sat`, change and expiry. The fee is in satoshis and includes any sub-dust remainder.

```sh
olivine_owner --method get_operation \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"operation_id\":\"$OPERATION_ID\"}"
```

If you approve the displayed payment, take `PREVIEW_DIGEST` and `POLICY_REVISION` from that owner result's `preview_digest` and `preview.policy_revision`. Use a fresh `APPROVE_KEY` and the authenticated recovery generation. The authority checks the original integration grant, exact preview, policy and recovery context. To reject it instead, use `reject_payment` with the same decision fields and its own request key.

```sh
olivine_owner --method approve_payment \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"operation_id\":\"$OPERATION_ID\",\"preview_digest\":\"$PREVIEW_DIGEST\",\"expected_policy_revision\":\"$POLICY_REVISION\",\"expected_recovery_generation\":\"$RECOVERY_GENERATION\",\"request_key\":\"$APPROVE_KEY\"}"
```

Approval authorizes this payment's bounded ordinary relay under current conditions. Signing and admission remain separate guarded steps. Track the same operation until validated chain accounting establishes confirmation or conflict. An `uncertain` operation can hold the account gate. [Payment states and confirmation](Payments.md)

## Reconnect, revoke and stop

Restart the bridge and complete MCP initialization after a disconnect. Use `get_operation` with the operation ID. If a prepare result was lost before the ID was known, the originating integration can look it up with the wallet ID, `effect_kind: "prepare_payment"` and the original prepare request key. To resolve an ambiguous effect, deliberately replay the original method, key and payload. An equal replay resolves the original operation and a changed payload conflicts. A new MCP correlation ID is fine. A new wallet request key is a new intention.

Revoke from the owner terminal using the integration ID and a new revocation request key. Successful revocation prevents later handoff under that grant. Any already admitted liability remains subject to reconciliation, and the owner can inspect it by operation ID.

```sh
olivine_owner --method revoke_integration \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"integration_id\":\"$INTEGRATION_ID\",\"request_key\":\"$REVOKE_KEY\"}"
```

End the client bridge by closing its input. Use owner shutdown and wait for the foreground process to exit.

```sh
olivine_owner --method shutdown
```

An intact restart begins locked. It reconciles retained operations before admitting integration calls after unlock. Provably unsubmitted preparations can close during restart, and admitted liabilities and counters persist. [Runtime lifecycle](Runtime.md#process-lifecycle)

## Reproduce the local checks

From the Olivine checkout, build the executable before the process tests.

```sh
cargo build --locked --offline
cargo test --locked --offline --test runtime_cli chain_store::
cargo test --locked --offline --test runtime_cli mcp::
```

The executable tests use disposable fixture authority and local sockets. They exercise initialization, discovery, authentication, tool calls and errors, bridge disconnect and replay, and authority restart. Historical fixtures give evidence of actual-time readiness refusal. Positive payment approval and relay semantics use separate controlled-time tests with loopback peers. [Evidence and deferred qualification](Product.md#capability-and-maturity)
