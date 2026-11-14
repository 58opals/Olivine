# Install and set up Olivine on macOS

Use a native Apple silicon Mac with local APFS storage and Terminal. A local macOS archive contains the standalone `olivine` executable and this guide. The executable uses macOS system services. It can run without a development toolchain or language runtime. Confirm the archive identity, supported macOS build and signing status in its accompanying release information before opening it.

## Install alongside your data

Keep each executable in its own installation directory and keep wallet state elsewhere. Set `ARCHIVE` to the archive’s absolute path and print its SHA-256. Compare that value with the digest supplied through your trusted release channel before proceeding.

```zsh
shasum -a 256 "$ARCHIVE"
```

Choose an unused `INSTALL_DIR` for this archive, even when the version string matches a previous build.

```zsh
INSTALL_DIR="$HOME/Olivine-bin/local-build"
mkdir -p "$HOME/Olivine-bin"
if mkdir -m 700 "$INSTALL_DIR" && tar -xzf "$ARCHIVE" -C "$INSTALL_DIR"; then
  OLIVINE="$INSTALL_DIR/olivine"
  "$OLIVINE" --version
fi
```

An ad hoc local archive can pass signature integrity verification and still be rejected by Gatekeeper. If macOS blocks the executable, stop and check the archive provenance and signing status with the provider.

## Set up a dedicated wallet

Use a short absolute path in an existing owner-controlled directory. The wallet authority uses Unix socket paths beneath this directory. For an offline first-use exercise, choose a fresh directory, leave the wallet unfunded and select Mainnet. The checkpoint headers are embedded in the executable.

```zsh
WALLET_DIR="$HOME/Olivine-wallet"

olivine_passphrase() {
  builtin setopt localoptions noxtrace
  local +x phrase prompt
  prompt="${1:-Wallet passphrase (16–1024 bytes)}"
  IFS= builtin read -rs "phrase?${prompt}: " </dev/tty || return
  builtin print -u2 ''
  builtin print -rn -- "$phrase"
}

olivine_passphrase | "$OLIVINE" setup init --directory "$WALLET_DIR" --profile mainnet
"$OLIVINE" setup serve --directory "$WALLET_DIR" --peer 127.0.0.1:0
```

The passphrase function reads silently in macOS Terminal's zsh and sends the exact typed bytes through a pipe. Keep the passphrase in your own custody. To select an already complete matching guided wallet, run `setup init` with the same arguments directly. If setup reports an incomplete or ambiguous directory, preserve it and check the diagnostic. Choose a fresh directory only when you intend to create a distinct wallet. An existing advanced runtime layout continues to use the owner commands for that layout. [Runtime guide](Runtime.md#run-the-wallet-on-macos)

The foreground authority starts locked. The loopback port zero shown above is for the offline exercise. Select an explicit supported peer when operating a connected wallet. Leave the authority terminal open. In a second zsh Terminal, set the same `OLIVINE` and `WALLET_DIR` variables and define the same passphrase function.

```zsh
"$OLIVINE" setup status --directory "$WALLET_DIR"
olivine_passphrase | "$OLIVINE" setup unlock --directory "$WALLET_DIR"
"$OLIVINE" setup connect --directory "$WALLET_DIR"
```

Connect enrolls one account-scoped integration for inspection and receive requests. The grant lasts until revoked. Copy the printed `command` and `args` into a local stdio MCP server entry in your host. Start it under the same macOS account as the authority. The bridge reads its own protected credential file. The launch configuration needs no key or passphrase. Keep the credential, owner bootstrap and passphrase out of host configuration, prompts and logs. Run the same connect command again to show an existing launch configuration. If setup reports a consumed credential and a missing key file, revoke that client and explicitly choose a new client name with `setup connect --client NAME`. [MCP operation and payment scopes](MCP.md)

After discovery, call `list_wallets` to verify authenticated access and `list_accounts` to find its account. Use those identities for `get_sync_status` and `get_balance`. A fresh offline wallet has incomplete coverage, unavailable amounts and blocked spending. The offline exercise can still allocate a receive address and replay that request. Leave the exercise wallet unfunded. [Receive and replay](MCP.md#request-a-receive-address)

An existing project with support for project-scoped local stdio servers can use the launch configuration. Keep the dedicated wallet and its protected credential outside the project. After a disconnect, follow the reconnect steps and verify with an authenticated read before replaying a request. [Connection troubleshooting](MCP.md#reconnect-revoke-and-stop)

### Connect a client for owner-approved payments

The default scope for a new client is `receive`, which permits inspection and receive requests. If you want a client to prepare, request submission of, or cancel a payment, enroll it explicitly under a new name while the wallet is unlocked and its payment policy is `approvalRequired`.

```zsh
"$OLIVINE" setup connect --directory "$WALLET_DIR" --client payments --scope payments
```

Use the printed command and arguments for that client. The wallet's current payment policy governs later calls. Keep `approvalRequired` enabled for owner-approved payments. Revoke the payment grant before changing that policy if you want this client to retain access only under owner approval. A client name keeps its original scope. To change a client's access, revoke it and enroll a different name with the intended scope, then replace the host entry. [Review and decide a payment](MCP.md#request-and-approve-a-payment)

## Inspect owner status

Run status from the owner Terminal. Omit `--client` to inspect the default `mcp` client. For a named client, use the name selected at enrollment.

```zsh
"$OLIVINE" setup status --directory "$WALLET_DIR" --client payments
```

Locked status reports the process state. Unlock first to see the checked wallet and client details. Status shows the selected and scanned tips, last peer observation in Unix UTC seconds, spending readiness, any blocker, the current payment policy and the selected client’s permissions. Historical coverage can remain readable after its observation ages out. An active grant gives the selected client its listed capabilities. Verify the host connection separately with `list_wallets`.

- For incomplete or stale synchronization, check the configured peer and the selected and scanned tips. Leave the wallet offline when rehearsing. To request synchronization with a configured supported peer, use the owner command below.
- For pending approval or payment reconciliation, use `setup payments`, then inspect the exact operation. A held liability can survive a restart, revocation or checkpoint restore.
- For a pending final checkpoint restore, check the printed recovery point and the exclusive-succession requirements before activation. A restricted legacy package lacks the retained authority history required for spending. [Recovery options](#recover-a-wallet-from-a-final-checkpoint)

### Request synchronization as the owner

A guided inspection and receive client leaves synchronization to the owner. This procedure uses the same running authority and its managed wallet path. Copy the wallet ID, account ID and recovery generation from authenticated unlocked `setup status` into `WALLET_ID`, `ACCOUNT_ID` and `RECOVERY_GENERATION`. Set `PROFILE` to the network used at setup.

```zsh
PROFILE=mainnet
olivine_owner() {
  "$OLIVINE" runtime owner --profile "$PROFILE" --state-dir "$WALLET_DIR/wallet" \
    --wallet-id "$WALLET_ID" --recovery-generation "$RECOVERY_GENERATION" "$@"
}
```

Generate `SYNC_KEY` once for a new synchronization intention. Keep the command, key and exact parameters before sending. If the result is uncertain, keep that key and inspect or replay the same intention.

```zsh
SYNC_KEY=$("$OLIVINE" request-key)
olivine_owner --method synchronize_account \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"account_id\":\"$ACCOUNT_ID\",\"request_key\":\"$SYNC_KEY\"}"
```

Retain the returned operation ID. To follow progress, replace `OPERATION_ID` with that ID and run the read below. Check `setup status` again for coverage, freshness and spend readiness.

```zsh
olivine_owner --method get_operation \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"operation_id\":\"$OPERATION_ID\"}"
```

## Find and review payments

```zsh
"$OLIVINE" setup payments --directory "$WALLET_DIR"
```

The unlocked owner can find retained payments awaiting approval and admitted payments that still need reconciliation. The list shows the original expiry for a pending approval. Copy the printed operation ID to inspect the exact record.

```zsh
"$OLIVINE" setup payment --directory "$WALLET_DIR" --operation-id "$OPERATION_ID"
```

If a page ends with a cursor, set `CURSOR` to the printed value and continue with `setup payments --directory "$WALLET_DIR" --cursor "$CURSOR"`. Start again without the cursor if it becomes stale. Check the exact preview before approving or rejecting. [Decide a payment and retain its request key](MCP.md#request-and-approve-a-payment)

## Read two passphrases in Terminal

Define this zsh function in the Terminal you use for recovery. It reads both phrases without echo and sends the exact bytes, each preceded by its little-endian byte length, through a pipe. Each phrase must be 16–1024 bytes.

```zsh
olivine_restore_input() {
  builtin setopt localoptions noxtrace
  local +x recovery new phrase n lo hi first_prompt second_prompt
  local LC_ALL=C
  first_prompt="${1:-Recovery package passphrase}"
  second_prompt="${2:-New wallet passphrase}"
  IFS= builtin read -rs "recovery?${first_prompt}: " </dev/tty || return
  builtin print -u2 ''
  IFS= builtin read -rs "new?${second_prompt}: " </dev/tty || return
  builtin print -u2 ''
  if (( ${#recovery} < 16 || ${#recovery} > 1024 || ${#new} < 16 || ${#new} > 1024 )); then
    builtin print -u2 'Both passphrases must be 16–1024 bytes.'
    return 1
  fi
  for phrase in "$recovery" "$new"; do
    n=${#phrase}
    builtin printf -v lo '%03o' "$(( n & 255 ))"
    builtin printf -v hi '%03o' "$(( n >> 8 ))"
    builtin printf '%b%s' "\\$lo\\$hi" "$phrase"
  done
}
```

## Recover a wallet from a final checkpoint

Use a final checkpoint when you are ready to retire the original wallet. It preserves the complete retained address and authority history, payment liabilities and contextual headers. Plan an interruption and close your integration bridges. Stop the authority, then wait for its foreground Terminal command to exit before sealing. If an abrupt exit left stale endpoints, use the endpoint recovery procedure before sealing.

Create a private directory outside the wallet setup, such as a dedicated owner-only directory on local APFS. Choose an absent output filename. Use a separate recovery passphrase of 16–1024 bytes and keep it apart from the encrypted checkpoint. The [two-phrase helper](#read-two-passphrases-in-terminal) accepts prompt labels and keeps typed input out of arguments, environment variables and terminal output.

```zsh
CHECKPOINT_DIR="$HOME/Olivine-checkpoints"
mkdir -m 700 "$CHECKPOINT_DIR"
CHECKPOINT="$CHECKPOINT_DIR/wallet-final.oliv"

"$OLIVINE" setup stop --directory "$WALLET_DIR"
```

Wait for the foreground authority to exit, then seal.

```zsh
olivine_restore_input "Current vault passphrase" "Checkpoint recovery passphrase" |
  "$OLIVINE" setup seal-recovery --directory "$WALLET_DIR" --output "$CHECKPOINT"
```

Seal retires the source. Record the printed 64-digit recovery point separately and keep an independently stored copy of the encrypted checkpoint. Compare the file digest of the copy with the original using `shasum -a 256`. The recovery point identifies the captured wallet and header state. It cannot establish whether another copy advanced past that point.

If export was interrupted or the result was lost, keep the original directory and any output file. A retired source cannot serve again. Run `resume-sealed-recovery` with the same recovery phrase and output path to verify a matching output or complete publication. A mismatching file is preserved. You can supply a different absent output path in an existing private directory.

```zsh
olivine_passphrase "Checkpoint recovery passphrase" |
  "$OLIVINE" setup resume-sealed-recovery --directory "$WALLET_DIR" --output "$CHECKPOINT"
```

For restore, set `CHECKPOINT` to the absolute path of the released artifact, `RECOVERY_POINT` to the recorded digits without the final period, and `RESTORED_DIR` to a new absent path. Select the original network. Wrong phrase, network or point prevents a restore. If publication is interrupted after creation begins, preserve the checkpoint and the destination files before choosing a different absent path.

```zsh
RESTORED_DIR="$HOME/Olivine-restored"
olivine_restore_input "Checkpoint recovery passphrase" "New wallet passphrase" |
  "$OLIVINE" setup restore-checkpoint --directory "$RESTORED_DIR" --profile mainnet \
    --package "$CHECKPOINT" --point "$RECOVERY_POINT"
"$OLIVINE" setup serve --directory "$RESTORED_DIR" --peer 127.0.0.1:0
```

The example serves on loopback port zero for local inspection. In the owner Terminal, set the same `OLIVINE`, `RESTORED_DIR` and `RECOVERY_POINT` values. Unlock with the new vault phrase and inspect the recovery point and retained liability count.

```zsh
olivine_passphrase "New wallet passphrase" |
  "$OLIVINE" setup unlock --directory "$RESTORED_DIR"
"$OLIVINE" setup status --directory "$RESTORED_DIR"
```

Activate only after confirming that every other copy capable of allocating addresses or signing has been fenced and no copy advanced past this checkpoint. Apply that rule to each restore, including a second restore of the same artifact. If later activity is known or cannot be ruled out, keep the wallet restricted and preserve the available evidence.

```zsh
"$OLIVINE" setup activate-recovery --directory "$RESTORED_DIR" \
  --point "$RECOVERY_POINT" --confirm-exclusive yes
"$OLIVINE" setup connect --directory "$RESTORED_DIR" --client restored --scope receive
```

Use the fresh launch configuration in your MCP host. The new owner can inspect retained operations and replay owner-origin requests. Old integration credentials are retired. Activation creates no live chain evidence or new payment permission. An admitted payment may still hold its inputs even if handoff is unknown or the peer reported nothing. A local handoff does not establish confirmation. Spending still requires current synchronization, confirmed eligible funds, resolution of held liabilities and applicable approval. [Recovery contract](Wallet.md#final-recovery-checkpoints) · [Payment lifecycle](Payments.md)

## Export and restore a restricted recovery package

With the original authority running and unlocked, select a new filename in the wallet directory. Use a separate package passphrase of 16–1024 bytes. The example creates `wallet/recovery.oliv` inside the setup directory.

```zsh
olivine_passphrase "Recovery package passphrase (16–1024 bytes)" |
  "$OLIVINE" setup export-recovery --directory "$WALLET_DIR" --filename recovery.oliv
```

Keep a protected copy of the encrypted package apart from the original state and keep its passphrase separately. If the export reply is lost, check the selected file before taking further action. The export preserves the original wallet and its payment records.

To rehearse restore, select the same network as the package and a new, absent destination under an existing owner-controlled parent. Define [the two-phrase helper](#read-two-passphrases-in-terminal) first.

```zsh
RECOVERY_PACKAGE="$WALLET_DIR/wallet/recovery.oliv"
RESTORED_DIR="$HOME/Olivine-restored"
olivine_restore_input |
  "$OLIVINE" setup restore --directory "$RESTORED_DIR" --profile mainnet \
    --recovery-package "$RECOVERY_PACKAGE"
```

The restored wallet starts locked and restricted. It preserves the original keys, wallet identity, known address ranges and payment policy. It gets a new recovery generation and owner bootstrap. The package lacks grants, retained requests, payment liabilities and accounting history. Restoration creates no fresh proof. Preserve the original wallet for its payment and authorization history.

For a local inspection, start the restored authority with `setup serve --directory "$RESTORED_DIR" --peer 127.0.0.1:0`, unlock with the new wallet passphrase in a second Terminal, and run `setup status`. The restricted copy remains unavailable for client enrollment and spending. If a restore is interrupted, keep the package and any files at the destination. The restore command requires an absent destination. [Recovery limits](Wallet.md#supported-state-and-recovery-limits)

## Disconnect, update and remove

Disable the client entry in the MCP host and close its bridge. To withdraw access, use `setup revoke --directory "$WALLET_DIR"` from the owner terminal while unlocked. Include `--client NAME` for a named client. Use `setup stop --directory "$WALLET_DIR"` and wait for the authority to exit. If an abrupt exit left stale endpoints, run `setup recover-endpoints --directory "$WALLET_DIR"` with the authority stopped, then start it again. A restart begins locked.

For an update, verify the archive and read its compatibility and recovery notes before opening the wallet. Extract it into a new installation directory. Stop the bridge and authority, point the owner Terminal at the new executable, and keep the original wallet directory and client name. Start the new executable and inspect its locked status before unlocking. Then run the same `setup connect` command to obtain the launch configuration with the new executable path. Replace the host entry, start a bridge, and verify authenticated inspection and request replay before retiring the previous executable. Downgrade safety depends on the wallet and store formats supported by both versions. A retired source cannot serve. Executables that predate final checkpoints cannot open checkpoint-restored wallets. Preserve existing data and follow the release’s recovery instructions if startup fails.

To remove the software, disconnect and stop it, then remove only the installation directory you chose above. Keep the dedicated wallet directory, including its encrypted wallet, headers and owner bootstrap, if you intend to use it again. Deleting or revoking a client credential does not resolve an already admitted payment liability. [Payment lifecycle](Payments.md)
