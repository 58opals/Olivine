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
  local +x phrase
  IFS= builtin read -rs 'phrase?Wallet passphrase (at least 16 bytes): ' </dev/tty || return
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

## Disconnect, update and remove

Disable the client entry in the MCP host and close its bridge. To withdraw access, use `setup revoke --directory "$WALLET_DIR"` from the owner terminal while unlocked. Use `setup stop --directory "$WALLET_DIR"` and wait for the authority to exit. If an abrupt exit left stale endpoints, run `setup recover-endpoints --directory "$WALLET_DIR"` with the authority stopped, then start it again. A restart begins locked.

For an update, extract the verified new archive into a new installation directory. Stop the bridge and authority, point the client command and owner terminal at the new executable, and keep the original wallet directory and client name. Start the authority and inspect its locked status before unlocking. Keep the previous executable until the new one passes inspection and reconnect. Follow any release-specific compatibility or recovery instructions before changing versions.

To remove the software, disconnect and stop it, then remove only the installation directory you chose above. Keep the dedicated wallet directory, including its encrypted wallet, headers and owner bootstrap, if you intend to use it again. Deleting or revoking a client credential does not resolve an already admitted payment liability. [Payment lifecycle](Payments.md)
