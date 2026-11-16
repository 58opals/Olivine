# Install and set up Olivine on macOS

Use a native Apple silicon Mac with local APFS storage. The uncompressed macOS USTAR archive (`.tar`) contains the standalone `olivine` executable, documentation, `FILE-SHA256SUMS` and `BUILD-INFO.txt`. Obtain the archive’s SHA-256 separately through a trusted release channel. The bundled manifest checks extracted files. The separately obtained digest establishes which archive to extract. No source checkout, development tools or separately installed language runtime are required.

## Install and connect to a local host

For guided installation, use an exact macOS arm64 archive and its independently supplied SHA-256. Identify the runtime version and platform in the release information before running an executable. A source repository URL alone supplies no archive identity. If no reviewed MCP artifact is available for that URL, report the acquisition gap and preserve existing wallet and host state. Private preview artifacts are for local evaluation. If macOS blocks the executable, stop and keep its security protections enabled.

An operator or local assistant can carry out the following steps. Use the same macOS account for the owner and the host.

1. [Verify and extract](#install-alongside-your-data) a trusted initial copy if a compatible Olivine executable is absent. Use that verified executable to run `setup install --archive ABS --sha256 HEX` for the durable managed installation. Use the returned `executable` value for all later commands. Quote paths with spaces or pass an argument array. An existing compatible installation returns its original path.
2. Run that executable with `setup prepare`. The default wallet location requires no path input. Use the existing explicit `--directory` only when the owner has selected a custom wallet. A fresh wallet uses Mainnet. The default start has no selected network endpoint and uses the local offline setting. Existing wallet policy and recovery restrictions carry forward.
3. When the result is `ownerInputRequired`, launch the entire returned `owner_command` in the owner's interactive Terminal. The included expected-directory argument binds the handoff to the selected wallet. The owner enters the passphrase there with echo suppressed, and confirms a new phrase in the same session. Keep passphrases out of chat, shell arguments, environment and diagnostic output. After that Terminal command finishes, run `setup prepare` again. It starts or reuses one authority and prepares the same inspection and receive grant on repeated runs.
4. When prepare returns `hostRegistrationRequired`, use its returned `launcher` command and argument array in the [chosen local MCP host](MCP.md#register-a-local-mcp-host). Check the exact host and configuration scope. Apply any requested host permission, reload or session change only within that scope. Verify discovery, then compare the wallet and account IDs with prepare's `expected_identity` using `list_wallets` and `list_accounts`. Then call `get_sync_status`. A tool list can appear while the wallet is locked or unavailable. A fresh offline wallet has incomplete coverage, unavailable balances and blocked spending.

`setup install` checks the separately supplied digest, reads the bounded uncompressed USTAR archive in Rust and verifies the package layout and bundled inventory before publishing one install. It uses macOS `/usr/bin/xattr` to read quarantine metadata and refuses if it cannot check or if the archive is quarantined. `setup authorize` uses macOS `/bin/zsh` for hidden Terminal line input. Olivine owns the prompt sequence, checks the exact confirmation bytes and handles wallet custody in Rust. The first-copy bootstrap below uses the built-in macOS utilities `xattr`, `shasum` (which uses the system Perl), `mkdir`, `tar` and `cat` from zsh. The default location is under `~/Library/Application Support/Olivine/installs/` and includes the version and archive digest. Use an existing owner-private parent if selecting an explicit `--destination`. Versions coexist. A changed or ambiguous install is refused and preserved. Keep the trusted archive and digest available for validation and removal. [Managed updates and removal](#managed-updates-and-removal)

### Guided setup results

The `setup prepare`, `setup authorize` and `setup start` commands return one JSON object with `schema_version: 1`. Read `status` and `next_action` before attempting another step. An operational refusal reports `status: "blocked"`, a stable `code`, a `next_action` and an owner-readable `message`. Invalid command syntax uses exit 2 and the usage diagnostic.

| Status | Next action |
| --- | --- |
| `ownerInputRequired` | Run the returned command and argument array in the owner's Terminal, then prepare again. |
| `ownerReady` | Run prepare again after protected input succeeds. |
| `authorityAvailable` | Run prepare to inspect the wallet and determine its next step. |
| `authorityBusy` or blocked `authorityPending` | Wait for a transition and retry prepare. |
| `hostRegistrationRequired` | Install or reuse the exact generated host entry, check the live connection and authenticate a wallet read. Host discovery and authentication are still `unverified` in this response. |
| Blocked `authorityIncompatible` or `authorityUnverified` | Inspect the selected authority. Preserve its data and resolve the installed version, interrupted startup or recorded stale endpoints before starting another process. |
| Blocked `recoveryRequired` or `clockUnavailable` | Keep the wallet and use its recovery or clock instructions. |

Machine results distinguish `wallet_state`, `authority_state`, `local_grant`, `sync_coverage`, `spend_ready` and the host checks when the observations are available. A fresh default authority starts with `network_configuration: "unconfigured"`. A compatible reused authority can report `"unknown"` for its configured endpoint. The authenticated sync tools report the current coverage and spending blocker. Keep that distinction when reporting status.

### Stop and restart a managed authority

`setup start` starts the authority locked with no terminal input and can reuse an authenticated, compatible authority for the same wallet. There is no login service. `setup stop` requests orderly shutdown. Wait until `setup status` reports offline before another start. Run `setup prepare` to resume and open the owner Terminal only if it asks for input. If the clock guard refuses after wake, check the clock and use the same stop, start and private authorization sequence. A responding host bridge can survive an authority restart. A host that closed its stdio transport may need to reconnect or open a fresh session. [Clock and wake recovery](#restart-if-clock-is-unavailable-after-wake)

### Managed updates and removal

Install a reviewed update side by side. Stop the old authority and wait for it to exit. If you use an explicitly selected peer, run `setup start --peer IP:PORT` with that peer on the new executable before preparing the same wallet. Otherwise, prepare starts offline. Check compatibility with the stored wallet, header format and selected chain rules. Use the new generated launch entry when the host configuration is updated within the intended scope. Authenticate and confirm the same wallet after reconnect. Keep the old installation until the replacement works.

After stopping the authority and removing or disabling the host entry that names an old install, use `setup uninstall --archive ABS --sha256 HEX` with the original verified archive and the same explicit destination if one was used. It validates the exact installation inventory and moves it to a retired sibling. Wallet state and recovery data remain in their separate locations. A changed install is preserved for inspection.

## Choose where files live

Use macOS Application Support for application-managed files on local APFS. Use Documents for files you explicitly save and manage. Create the installation and wallet parents once for the explicit-path examples below:

```zsh
(umask 077; mkdir -p "$HOME/Library/Application Support/Olivine/installs" \
  "$HOME/Library/Application Support/Olivine/wallets")
```

```text
~/Library/Application Support/Olivine/
  installs/local-build/          executable, build identity and shipped documentation
  wallets/default/              default guided wallet setup
    profile                     selected network
    headers.dat                 contextual header store
    headers.dat.lock            header writer lock
    wallet/
      wallet.oliv               encrypted wallet state
      owner.bootstrap           protected owner credential
      wallet.lock               wallet writer lock and endpoint record
      owner.sock, agent.sock    local endpoints while the authority runs
    clients/mcp/                one named integration
      enrollment                retained enrollment intention
      connection                public connection binding
      credential                protected integration credential
~/Documents/Olivine/             owner-created, only when saving files
  checkpoints/                  explicitly exported encrypted recovery checkpoints
  exports/                      selected copies of encrypted recovery packages
  reports/                      reports you choose to retain
```

On macOS, `setup init --profile mainnet` uses `~/Library/Application Support/Olivine/wallets/default` when `--directory` is omitted. Other guided setup commands use that same default, regardless of network. A matching existing setup is selected without creating another wallet; a different profile is refused. Choose an explicit `--directory` for an additional wallet or network. `setup paths` prints the default wallet directory, installation parent and suggested Documents directory as JSON without creating or opening wallet data. It reads the current process's `HOME`; start the authority and owner tools under the intended macOS account. Other platforms require explicit paths.

Fresh default initialization creates the private `Olivine/` and `wallets/` parents when needed, then one setup with `wallet/` and `clients/` children. It requires the existing macOS `Library/Application Support` parent. Explicit custom paths still require an existing parent. `setup connect` adds one `clients/NAME/` directory for each explicitly named client and prints an absolute wallet path for the host, so a host's default location cannot select another wallet. Temporary publication and synchronization files stay within their owning stores; lock files can remain after shutdown. Existing directories with incompatible permissions or ambiguous contents are preserved and refused, not repaired automatically.

Documents is an optional destination for owner-saved files, never the live-state default. macOS can synchronize Documents through iCloud Drive. Keep the live wallet, headers, bootstrap and client credentials on local APFS outside cloud-synchronized folders. Olivine does not detect or qualify cloud synchronization. Creating or using a wallet does not create Documents folders or export anything there automatically. Final checkpoint export requires an explicit output path outside the setup; the older restricted recovery export first writes inside `wallet/`, from which you can retain a protected encrypted copy. [Checkpoint recovery](#recover-a-wallet-from-a-final-checkpoint) · [Restricted recovery packages](#export-and-restore-a-restricted-recovery-package)

Restore always requires an explicit, fresh `--directory` destination; it never replaces the default wallet or makes a restored wallet the default automatically. Keep a verified checkpoint copy in independent owner-controlled storage; a local Documents copy alone does not protect against losing this Mac. Finite-grant exercises and manually retained request receipts are walkthrough material, not extra folders required by normal operation. Keep any such material in one dedicated private test directory. MCP host configuration belongs to the host.

Use short wallet paths because macOS limits local socket path length. If the default is too long for your account's home path, select a shorter absolute local `--directory`. Existing installations and wallets, including earlier `~/Olivine/` layouts, remain supported with explicit paths. No files are moved automatically. Continue using the old path until an intentional stop and recovery/migration procedure is complete; do not create a replacement wallet accidentally by omitting `--directory`. Remove an old installation by its exact `installs/NAME` path, never the whole Application Support or Documents directory. [Removal and data preservation](#remove-an-installation)

## Owner walkthrough

For this manual rehearsal, [prepare the parent directories](#choose-where-files-live) and use a local private archive, two Terminals, a chosen local stdio MCP host under the same macOS account, and a separate owner-controlled location for a verified checkpoint copy. Pick fresh, distinct paths for the installation, wallet, and restore. Keep this disposable wallet and its addresses permanently unfunded. The walkthrough uses Mainnet with the offline peer setting `127.0.0.1:0`. Keep passphrases, seeds, credential files, and recovered artifacts out of host prompts, screenshots, logs, and reports.

1. [Verify and install the archive](#install-alongside-your-data). Match its SHA-256 against the separately supplied digest. Compare the installed `BUILD-INFO.txt` archive revision and executable SHA-256 with the supplied record, then check the executable's `--version`. A documentation revision can preserve the same runtime version. If macOS blocks launch, keep system protections enabled and stop.
2. [Create the dedicated wallet and connect the host](#set-up-a-dedicated-wallet). Check that the authority starts locked before entering the passphrase in the owner Terminal. After unlock, expect an accepted clock and an active receive grant. In the host, call [the discovery and coverage methods](MCP.md#inspect-status-and-coverage). Expect the new wallet and account, incomplete coverage, unavailable balances and blocked spending.
3. [Save and submit a receive request](MCP.md#request-a-receive-address). Retain the original method, IDs and request key privately before sending. Repeat with the exact inputs and check that the operation ID and address match. Use `get_operation` with the wallet ID and operation ID to check that the retained result is still accessible. Keep the original inputs for the restart.
4. [Observe a separate finite grant expire](#observe-a-finite-grant). Keep the guided receive grant and its bridge in service for the next step. The finite-grant check uses owner status.
5. [Rehearse an orderly restart](#rehearse-an-orderly-restart). Record the stopped and locked refusals, then check for the same receive result after unlock. Check that the finite grant still shows its original expiry and is expired. If the host reports a closed transport, start a new host session as needed and record that separately. The [after-wake recovery steps](#restart-if-clock-is-unavailable-after-wake) describe manual stop, start and unlock when the clock guard refuses access.
6. [Revoke the guided receive grant](MCP.md#reconnect-revoke-and-stop) while the host bridge still responds. Expect a structured `unavailable` response from both `list_wallets` and the saved receive replay. Then close the bridge and disable its host entry.
7. [Seal and restore a final checkpoint](#recover-a-wallet-from-a-final-checkpoint). Sealing retires the source. Verify the encrypted copy's digest and restore into the fresh directory. Expect locked startup and restricted recovery after unlock. Activate only after you establish that every other surviving copy is fenced and none advanced past the recorded point. If you cannot establish that, leave the restore restricted. After activation, verify access with a newly enrolled receive client. Revoke this grant while unlocked before closing the bridge and stopping the restored authority.
8. [Retire only the installation](#remove-an-installation). Check that the original and restored wallet directories, client records and separate checkpoints are still present. If a step fails or its result is uncertain, record the public error and stop before any new effect. Preserve the files and use the linked recovery steps. In your observations, record outcomes, elapsed time and friction without wallet identifiers, addresses, request keys or protected material.

## Install alongside your data

Keep executable installs separate from wallets. Set `ARCHIVE` to the absolute archive path and replace `EXPECTED_ARCHIVE_SHA256` with the 64 lowercase hexadecimal digits supplied through your trusted channel. Choose an unused `INSTALL_DIR` for this archive, even when its version string matches a previous build. Keep paths with spaces quoted.

```zsh
ARCHIVE='/absolute/path/to/olivine-macos-arm64.tar'
EXPECTED_ARCHIVE_SHA256='replace-with-trusted-archive-digest'
INSTALL_DIR="$HOME/Library/Application Support/Olivine/installs/local-build"

olivine_install() {
  local attributes archive_hash expected="${EXPECTED_ARCHIVE_SHA256:-}"
  if [[ ${ARCHIVE:-} != /* || ${INSTALL_DIR:-} != /* ||
        ${#expected} -ne 64 || "$expected" == *[!0-9a-f]* ]]; then
    builtin print -u2 'Set absolute archive and installation paths and the trusted SHA-256.'
    return 1
  fi
  attributes=$(/usr/bin/xattr "$ARCHIVE") || return 1
  if [[ $'\n'"$attributes"$'\n' == *$'\ncom.apple.quarantine\n'* ]]; then
    builtin print -u2 'macOS quarantined the archive. Use the supported distribution path for this artifact.'
    return 1
  fi
  archive_hash=$(/usr/bin/shasum -a 256 < "$ARCHIVE") || return 1
  if [[ ${archive_hash%% *} != "$expected" ]]; then
    builtin print -u2 'The archive SHA-256 differs from the expected digest.'
    return 1
  fi
  (umask 077; /bin/mkdir -p -- "${INSTALL_DIR:h}") &&
    /bin/mkdir -m 700 -- "$INSTALL_DIR" &&
    /usr/bin/tar -xf "$ARCHIVE" -C "$INSTALL_DIR" &&
    (cd -- "$INSTALL_DIR" &&
      /usr/bin/shasum -a 256 -c FILE-SHA256SUMS &&
      /bin/cat BUILD-INFO.txt) &&
    "$INSTALL_DIR/olivine" --version || return 1
  OLIVINE="$INSTALL_DIR/olivine"
}

if olivine_install; then
  builtin print -r -- "Verified executable $OLIVINE"
fi
```

Continue after the `Verified executable` message. Check `BUILD-INFO.txt` against the version, platform and build details supplied with the archive. `--version` identifies the executable at the path you just ran. Keep the archive and file digests to identify the exact bytes. If the digest differs, obtain the intended archive. If extraction or file verification fails after the directory is created, preserve the failed install for inspection and use a new directory for another verified attempt.

This local prerelease can run after ordinary local extraction. The archive and file hashes establish byte identity. Signature integrity and local launch do not establish Gatekeeper acceptance for a download. If macOS blocks launch, preserve the files and ask the provider for a Developer ID-signed and notarized build for this platform.

## Set up a dedicated wallet

Use a short absolute path in an existing owner-controlled directory. The wallet authority uses Unix socket paths beneath this directory. For a first offline exercise, substitute a fresh, absent wallet path for the example path, leave the wallet unfunded and select Mainnet. The checkpoint headers are embedded in the executable.

### Authority Terminal

In the Terminal with the verified `OLIVINE` path, define the hidden-input helper and initialize the wallet. The shell starts the foreground authority only if initialization succeeds.

```zsh
WALLET_DIR="$HOME/Library/Application Support/Olivine/wallets/default"

olivine_passphrase() {
  builtin setopt localoptions noxtrace
  local +x phrase prompt
  prompt="${1:-Wallet passphrase (16–1024 bytes)}"
  IFS= builtin read -rs "phrase?${prompt}: " </dev/tty || return
  builtin print -u2 ''
  builtin print -rn -- "$phrase"
}

if (setopt pipefail; olivine_passphrase |
    "$OLIVINE" setup init --directory "$WALLET_DIR" --profile mainnet); then
  "$OLIVINE" setup serve --directory "$WALLET_DIR" --peer 127.0.0.1:0
fi
```

The passphrase function reads silently in macOS Terminal's zsh and sends the exact typed bytes through a pipe. Keep the passphrase in your own custody. To select an already complete matching guided wallet, run `setup init` with the same arguments directly. If setup reports an incomplete or ambiguous directory, preserve it and check the diagnostic. Choose a fresh directory only when you intend to create a distinct wallet. An existing advanced runtime layout continues to use the owner commands for that layout. [Runtime guide](Runtime.md#run-the-wallet-on-macos)

The foreground authority starts locked. The loopback port zero shown above is for the offline exercise. For a connected wallet, select an explicit peer for its network and check the [supported parent median-time interval](ChainProfile.md#bounded-rule-interval). Leave the authority Terminal open.

### Owner Terminal

Open a second zsh Terminal. Set `OLIVINE` and `WALLET_DIR` to the same paths and define the same `olivine_passphrase` helper there. Use the actual absolute path from your installation.

```zsh
OLIVINE="$HOME/Library/Application Support/Olivine/installs/local-build/olivine"
WALLET_DIR="$HOME/Library/Application Support/Olivine/wallets/default"
"$OLIVINE" setup status --directory "$WALLET_DIR"
```

When status reports that the wallet is locked, unlock with the passphrase used at initialization. Then check that status is unlocked.

```zsh
if (setopt pipefail; olivine_passphrase |
    "$OLIVINE" setup unlock --directory "$WALLET_DIR"); then
  "$OLIVINE" setup status --directory "$WALLET_DIR"
fi
```

### Connect the host

From the owner Terminal after unlock, enroll the default receive client.

```zsh
"$OLIVINE" setup connect --directory "$WALLET_DIR"
```

Connect enrolls one account-scoped integration for inspection and receive requests. The grant lasts until revoked. Copy the printed `command` and `args` into a local stdio MCP server entry in your host. Start it under the same macOS account as the authority. The bridge reads its own protected credential file. The launch configuration needs no key or passphrase. Keep the credential, owner bootstrap and passphrase out of host configuration, prompts and logs. Run the same connect command again to show an existing launch configuration. If setup reports a consumed credential and a missing key file, revoke that client and explicitly choose a new client name with `setup connect --client NAME`. [MCP operation and payment scopes](MCP.md)

Use the host’s tool interface to call `list_wallets` and verify authenticated access. Call `list_accounts` with the wallet ID. Use both IDs for `get_sync_status` and `get_balance`. A fresh offline wallet has incomplete coverage, unavailable amounts and blocked spending. The offline exercise can still allocate a receive address and replay that request. Leave the exercise wallet unfunded. [First host tool calls](MCP.md#inspect-status-and-coverage) · [Receive and replay](MCP.md#request-a-receive-address)

If the host exposes the bridge’s initialize response, check `serverInfo.version` for the version of the process that answered. A saved command path and a tool list can outlive a running connection. [Check the bridge version](MCP.md#identify-the-responding-bridge)

An existing project with support for project-scoped local stdio servers can use the launch configuration. Keep the dedicated wallet and its protected credential outside the project. If the host retains its previous configuration for the session, save and enable the intended entry, then open a fresh host session. After a disconnect, follow the reconnect steps and verify with an authenticated read before replaying a request. [Connection troubleshooting](MCP.md#reconnect-revoke-and-stop)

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

Status reports the process state and the version reported by the authenticated foreground authority, including while locked. If the authority is offline or the version read is unavailable or unsupported, status reports the version as unknown. If the version differs from the executable you intended to run, check the foreground authority Terminal, stop the authority normally, wait for it to exit and start it with the intended compatible executable.

Unlock first to see the checked wallet and client details. Status shows the selected and scanned tips, last peer observation in Unix UTC seconds, spending readiness, any blocker, the current payment policy and the selected client’s recorded permissions. Historical coverage can remain readable after its observation ages out. Verify the host connection separately with `list_wallets`.

- For the offline exercise, incomplete synchronization and blocked spending are expected. Connect the receive client and verify authenticated reads and receive replay while the wallet stays unfunded.
- If the authority reports that it cannot accept the clock after wake, follow the manual restart steps below.
- For a wallet operating with a supported peer, check incomplete or stale coverage against the selected and scanned tips. Request synchronization using the owner command below.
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

If the operation ends with blocker `unsupportedData`, keep the wallet and header store and check the [supported rule interval](ChainProfile.md#bounded-rule-interval). If the selected chain has reached that limit, resume with a compatible Olivine update that supports the next interval. Keep the original key for exact replay. Use a new request key for a new synchronization after the update. [Update the executable](#update-the-executable)

## Rehearse an orderly restart

In the offline exercise, save one successful receive request and its result. Leave the responding host bridge connected. From the owner Terminal, run `setup stop` for this wallet and wait for the authority Terminal to return to its prompt.

1. Check that `setup status` reports the authority offline. From the same host session, call `list_wallets` and check for a structured `unavailable` response.
2. In the authority Terminal, rerun `"$OLIVINE" setup serve --directory "$WALLET_DIR" --peer 127.0.0.1:0`. Check locked status in the owner Terminal and confirm another `unavailable` response from the same bridge.
3. Unlock in the owner Terminal with the original passphrase. Check for unlocked status and an accepted clock sample. From the host, verify `list_wallets`, then repeat the saved receive call with the same IDs and request key. Expect the original operation ID and address. Leave the wallet unfunded.

If the host instead reports that its transport closed, follow the steps to start and initialize a new bridge. [Reconnect, revoke and stop](MCP.md#reconnect-revoke-and-stop)

## Observe a finite grant

The guided receive grant lasts until revoked. To observe expiry with the shipped owner CLI, enroll a separate read-only grant for 120 seconds. Keep the authority unlocked with an accepted clock. In the owner Terminal, run `"$OLIVINE" runtime inspect-owner --profile mainnet --state-dir "$WALLET_DIR/wallet"` and set `WALLET_ID` and `RECOVERY_GENERATION` from the response. Set `ACCOUNT_ID` from the authenticated host read. Set `EXPIRY_DIR` to a fresh absolute path outside the wallet and installation, then create it with `mkdir -m 700 "$EXPIRY_DIR"`.

```zsh
olivine_expiry_owner() {
  "$OLIVINE" runtime owner --profile mainnet --state-dir "$WALLET_DIR/wallet" \
    --wallet-id "$WALLET_ID" --recovery-generation "$RECOVERY_GENERATION" "$@"
}
EXPIRY_KEY=$("$OLIVINE" request-key)
EXPIRY_AT=$(( $(/bin/date +%s) + 120 ))
olivine_expiry_owner --method enroll_integration \
  --credential-dir "$EXPIRY_DIR" --credential-name credential \
  --params "{\"wallet_id\":\"$WALLET_ID\",\"account_id\":\"$ACCOUNT_ID\",\"network\":1,\"capabilities\":[\"read\"],\"expires_at\":\"$EXPIRY_AT\",\"request_key\":\"$EXPIRY_KEY\"}"
```

Expect `credential_delivery` to be `written`. Keep the returned integration ID for local comparison and leave the protected credential file unopened. Run the following command before the deadline, after it passes, and again after restart and unlock. The matching integration's `expires_at` should equal the original deadline and `expired` should change from `false` to `true` and stay true across restart. This observes the owner record. The guided bridge's refusal is checked separately when you revoke its grant.

```zsh
olivine_expiry_owner --method list_integrations --params "{\"wallet_id\":\"$WALLET_ID\"}"
```

## Restart if clock is unavailable after wake

Run `setup status` in the owner Terminal. When unlocked, it shows whether the authority accepted a clock sample. An older authority or a failed status exchange can leave the clock status unknown. A rejected observation can occur after wake or when time is otherwise uncertain. A listed grant can remain on record while current client authorization is unavailable.

If the authority reports a rejected clock sample, check macOS Date & Time and wait for the system clock to be correct and stable. Run status again. If the authority still cannot accept time, follow these steps.

1. Keep any outstanding request’s original method, request key and arguments. Stop the authority with `setup stop --directory "$WALLET_DIR"` from the owner Terminal and wait for the foreground command to exit.
2. In the authority Terminal, run the same `setup serve` command as before with the same executable, wallet directory and intended peer. The authority starts locked. For the unfunded offline exercise, keep `127.0.0.1:0`.
3. Unlock with the existing vault passphrase in the owner Terminal and run `setup status` again. A healthy clock observation leaves synchronization and other spending checks in force. When connected to a supported peer, request fresh synchronization if status says chain evidence is unavailable.
4. Follow any recovery or client instructions in status. Once time is accepted and the client is usable, verify host access with `list_wallets`. After the read succeeds, look up or replay the outstanding request with its original method, key and arguments. An expired grant stays expired. A provably unsubmitted payment can close on restart, while admitted payment liabilities stay held.

If the clock remains unavailable, keep the wallet state and wait for a valid observation. The authority still requires UTC at or above the retained effect time. Use endpoint recovery only when starting after an abrupt exit leaves stale endpoints. If the host bridge exited, use the host’s connection controls to launch and initialize its replacement. [Stale endpoint recovery](Runtime.md#explicit-stale-endpoint-recovery) · [Host reconnect](MCP.md#reconnect-revoke-and-stop)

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

Create a private directory outside the wallet setup. The example uses Documents for the explicitly saved encrypted artifact; choose another owner-controlled location if you do not want it included in Documents synchronization. Choose an absent output filename. Use a separate recovery passphrase of 16–1024 bytes and keep it apart from the encrypted checkpoint. The [two-phrase helper](#read-two-passphrases-in-terminal) accepts prompt labels and keeps typed input out of arguments, environment variables and terminal output.

```zsh
CHECKPOINT_DIR="$HOME/Documents/Olivine/checkpoints"
(umask 077; mkdir -p "$CHECKPOINT_DIR")
CHECKPOINT="$CHECKPOINT_DIR/wallet-final.oliv"

"$OLIVINE" setup stop --directory "$WALLET_DIR"
```

Wait for the foreground authority to exit, then seal.

```zsh
olivine_restore_input "Current vault passphrase" "Checkpoint recovery passphrase" |
  "$OLIVINE" setup seal-recovery --directory "$WALLET_DIR" --output "$CHECKPOINT"
```

Seal retires the source. Record the printed recovery point of 64 hexadecimal digits separately. Copy the encrypted checkpoint to a new filename in independent owner-controlled storage. Keep the recovery phrase separately. Compare both SHA-256 values before using the copy.

```zsh
CHECKPOINT_COPY='/absolute/path/to/independent storage/wallet-final.oliv'
/usr/bin/shasum -a 256 "$CHECKPOINT" "$CHECKPOINT_COPY"
```

Keep the original artifact and retired source. For a restore from the verified copy, set `CHECKPOINT="$CHECKPOINT_COPY"`. The recovery point identifies the captured wallet and header state. The owner must establish whether any other copy advanced past that point.

If export was interrupted or the result was lost, keep the original directory and any output file. A retired source cannot serve again. Startup identifies the sealed source and directs you to checkpoint recovery; endpoint recovery cannot make it active again. Run `resume-sealed-recovery` with the same recovery phrase and output path to verify a matching output or complete publication. A mismatching file is preserved. You can supply a different absent output path in an existing private directory.

```zsh
olivine_passphrase "Checkpoint recovery passphrase" |
  "$OLIVINE" setup resume-sealed-recovery --directory "$WALLET_DIR" --output "$CHECKPOINT"
```

For restore, use the authority Terminal. Define the two-phrase helper there. Set `CHECKPOINT` to the absolute path of the released artifact or verified copy, `RECOVERY_POINT` to the recorded digits without the final period, and `RESTORED_DIR` to a new absent path. Select the original network. Wrong phrase, network or point prevents a restore. If publication is interrupted after creation begins, preserve the checkpoint and the destination files before choosing a different absent path.

```zsh
RESTORED_DIR="$HOME/Library/Application Support/Olivine/wallets/restored"
if (setopt pipefail; olivine_restore_input "Checkpoint recovery passphrase" "New wallet passphrase" |
    "$OLIVINE" setup restore-checkpoint --directory "$RESTORED_DIR" --profile mainnet \
      --package "$CHECKPOINT" --point "$RECOVERY_POINT"); then
  "$OLIVINE" setup serve --directory "$RESTORED_DIR" --peer 127.0.0.1:0
fi
```

The example serves on loopback port zero for local inspection. In the owner Terminal, set the same `OLIVINE`, `RESTORED_DIR` and `RECOVERY_POINT` values. Run status while locked, then unlock with the new vault phrase. Expect `Recovery: pending activation.` and check the recovery point and retained liability count.

```zsh
"$OLIVINE" setup status --directory "$RESTORED_DIR"
olivine_passphrase "New wallet passphrase" |
  "$OLIVINE" setup unlock --directory "$RESTORED_DIR"
"$OLIVINE" setup status --directory "$RESTORED_DIR"
```

Activate only after confirming that every other copy capable of allocating addresses or signing has been fenced and no copy advanced past this checkpoint. Apply that rule to each restore, including a second restore of the same artifact. If later activity is known or cannot be ruled out, keep the wallet restricted and preserve the available evidence.

```zsh
"$OLIVINE" setup activate-recovery --directory "$RESTORED_DIR" \
  --point "$RECOVERY_POINT" --confirm-exclusive yes &&
  "$OLIVINE" setup connect --directory "$RESTORED_DIR" --client restored --scope receive
```

Run `setup status --directory "$RESTORED_DIR" --client restored` and check that recovery is enabled and the new grant is active. In the offline exercise, the retained liability count stays at zero. Use the fresh launch configuration in your MCP host and verify access with `list_wallets`. The new owner can inspect retained operations and replay owner-origin requests. Old integration credentials are retired. Activation creates no live chain evidence or new payment permission. An admitted payment may still hold its inputs even if handoff is unknown or the peer reported nothing. A local handoff does not establish confirmation. Spending still requires current synchronization, confirmed eligible funds, resolution of held liabilities and applicable approval. [Recovery contract](Wallet.md#final-recovery-checkpoints) · [Payment lifecycle](Payments.md)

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
RESTORED_DIR="$HOME/Library/Application Support/Olivine/wallets/restored"
olivine_restore_input |
  "$OLIVINE" setup restore --directory "$RESTORED_DIR" --profile mainnet \
    --recovery-package "$RECOVERY_PACKAGE"
```

The restored wallet starts locked and restricted. It preserves the original keys, wallet identity, known address ranges and payment policy. It gets a new recovery generation and owner bootstrap. The package lacks grants, retained requests, payment liabilities and accounting history. Restoration creates no fresh proof. Preserve the original wallet for its payment and authorization history.

For a local inspection, start the restored authority with `setup serve --directory "$RESTORED_DIR" --peer 127.0.0.1:0`, unlock with the new wallet passphrase in a second Terminal, and run `setup status`. The restricted copy remains unavailable for client enrollment and spending. If a restore is interrupted, keep the package and any files at the destination. The restore command requires an absent destination. [Recovery limits](Wallet.md#supported-state-and-recovery-limits)

## Disconnect, update and remove

### Stop the current installation

Disable the client entry in the MCP host and close its bridge. If you want to withdraw the grant, use `setup revoke --directory "$WALLET_DIR"` while unlocked. Include `--client NAME` for a named client. For an update that keeps access, keep the existing client name and grant.

```zsh
"$OLIVINE" setup stop --directory "$WALLET_DIR"
```

Wait for the authority Terminal’s foreground command to exit and return to a prompt. If startup refuses stale endpoints after an abrupt exit, run `setup recover-endpoints --directory "$WALLET_DIR"` with the authority stopped. A restart begins locked.

### Update the executable

1. In a separate Terminal, verify the new archive using its separately supplied digest, read its compatibility notes and extract into a new installation directory. Keep the old owner Terminal pointed to the old executable while its authority is running. [Installation and verification](#install-alongside-your-data)
2. Stop the old bridge and authority from the old installation. After the authority exits, use the verified new executable path in the authority and owner Terminals. Keep the existing `WALLET_DIR`, network, intended peer and client name. Start the same wallet with `setup serve`. Check that it starts locked and unlock using its existing vault passphrase.
3. In the owner Terminal, run the same `setup connect` command used for the existing client, including its name when relevant. Replace the host entry with the returned command and arguments. Its command uses the new executable, and its arguments keep the existing wallet and client.
4. Run `setup status` to check the running authority’s version. Start a new bridge through the host and check the version in its initialize response when the host exposes it. If the host still uses its previous launch configuration, open a fresh session with the verified entry. Verify `list_wallets` and `list_accounts` before a retained request lookup or exact replay. Keep the earlier executable until those checks pass. [Identify the responding bridge](MCP.md#identify-the-responding-bridge)

An older executable can reopen the wallet only when it supports the stored wallet and header formats and the selected chain rules. Use a Faster Blocks-capable executable for a Chipnet wallet or header store that has advanced into the new interval. Executables that predate final checkpoints cannot open checkpoint-restored wallets. A retired source cannot serve. If the new executable refuses startup, keep the original wallet directory and check the diagnostic and recovery instructions before trying another version or creating state. The Chipnet profile activates Faster Blocks at parent 11-header median time `1794744000` on each branch and refuses candidates whose parent's median reaches `1826280000`. Compare the network and boundary before synchronizing. [Supported intervals](ChainProfile.md#bounded-rule-interval)

### Remove an installation

Disable any host entry that still points to the installation and stop its processes. In Finder, choose Go to Folder and enter the exact `INSTALL_DIR` used for that extraction. Check that it contains the executable and `BUILD-INFO.txt` for the build being removed. Move only that installation directory to Trash. Keep `WALLET_DIR`, its wallet, headers, owner bootstrap and client records, and separately stored recovery artifacts. Removing the installation leaves wallet data and recorded payment liabilities intact. [Payment lifecycle](Payments.md)
