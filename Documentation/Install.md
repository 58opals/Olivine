# Install and set up Olivine on macOS

Use a native Apple silicon Mac with local APFS storage and Terminal. A local macOS archive contains the standalone `olivine` executable and this guide. The executable uses macOS system services. It can run without a development toolchain or language runtime. Confirm the archive identity, supported macOS build and signing status in its accompanying release information before opening it.

## Install alongside your data

Choose a new directory for the executable. Keep wallet state in a separate dedicated directory. Set `ARCHIVE` to the absolute path of the verified archive.

```zsh
INSTALL_DIR="$HOME/Olivine-bin/0.1.0"
mkdir -p "$HOME/Olivine-bin"
if mkdir -m 700 "$INSTALL_DIR" && tar -xzf "$ARCHIVE" -C "$INSTALL_DIR"; then
  OLIVINE="$INSTALL_DIR/olivine"
  "$OLIVINE" --version
fi
```

If macOS blocks the executable, stop and check the archive provenance and signing status with the provider.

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

Connect enrolls one account-scoped integration for inspection and receive requests. The grant lasts until revoked. The command prints the executable and argument array to configure as a local stdio MCP server. The bridge reads its protected credential file under the same macOS account. Keep the credential, owner bootstrap and passphrase out of host configuration, prompts and logs. An existing connection can be shown again with the same command. If setup reports a consumed credential and a missing key file, revoke that client and explicitly choose a new client name with `setup connect --client NAME`. [MCP operation and payment scopes](MCP.md)

After discovery, call `list_wallets` to verify authenticated access and `list_accounts` to find its account. Use those identities for `get_sync_status` and `get_balance`. Expect incomplete coverage, unavailable amounts and blocked spending on the fresh offline wallet.

An existing project with support for project-scoped local stdio servers can use the launch configuration. Keep the dedicated wallet and its protected credential outside the project. If the host shows tools after a disconnect, verify the transport with a real read and follow the reconnect steps before replaying a request. [Connection troubleshooting](MCP.md#reconnect-revoke-and-stop)

### Connect a client for owner-approved payments

The default scope for a new client is `receive`, which permits inspection and receive requests. If you want a client to prepare, request submission of, or cancel a payment, enroll it explicitly under a new name while the wallet is unlocked and its payment policy is `approvalRequired`.

```zsh
"$OLIVINE" setup connect --directory "$WALLET_DIR" --client payments --scope payments
```

Use the printed command and arguments for that client. The wallet's current payment policy governs later calls. Keep `approvalRequired` enabled for owner-approved payments. Revoke the payment grant before changing that policy if you want this client to retain access only under owner approval. A client name keeps its original scope. To change a client's access, revoke it and enroll a different name with the intended scope, then replace the host entry. [Review and decide a payment](MCP.md#request-and-approve-a-payment)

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

For an update, verify the archive and read its compatibility and recovery notes before opening the wallet. Extract it into a new installation directory. Stop the bridge and authority, point the client command and owner terminal at the new executable, and keep the original wallet directory and client name. Start the authority and inspect its locked status before unlocking. Verify authenticated inspection and reconnect before retiring the previous executable. Keeping the old executable provides a separate install. Downgrade safety depends on the wallet and store formats supported by both versions. Preserve the original state and follow the release's recovery instructions if startup fails.

To remove the software, disconnect and stop it, then remove only the installation directory you chose above. Keep the dedicated wallet directory, including its encrypted wallet, headers and owner bootstrap, if you intend to use it again. Deleting or revoking a client credential does not resolve an already admitted payment liability. [Payment lifecycle](Payments.md)
