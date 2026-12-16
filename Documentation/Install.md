# Install and set up Olivine

For macOS, use a native Apple silicon Mac with macOS 27.3 and local APFS storage. The standalone executable uses tools shipped with macOS. End users need no source checkout, development tools, package manager or separately installed language runtime. For Ubuntu x86-64, follow the [verified Linux executable procedure](#install-a-verified-linux-executable). [Platform and build profile](AgentRuntime.md#platform-and-build-profile)

## Install from the repository URL

Start at the [Olivine repository](https://github.com/58opals/Olivine) and check its [releases](https://github.com/58opals/Olivine/releases) for a reviewed macOS arm64 MCP release. Its release information must identify the exact runtime version, artifact filename, supported macOS version and architecture, expected publisher signing identity, SHA-256 and install instructions. If those inputs are missing, report which artifact or verification input is unavailable before installing or changing wallet or host state. The repository URL cannot supply a private preview.

For a private rehearsal, obtain the exact local `.tar` archive from the preview provider and get its filename, runtime version, platform, build identity and expected archive SHA-256 through a trusted channel. The uncompressed USTAR archive contains `olivine`, the shipped docs, `FILE-SHA256SUMS` and `BUILD-INFO.txt`. The expected digest identifies the archive bytes and the bundled manifest checks the extracted files. Publisher trust comes from the trusted handoff. A checksum by itself does not authenticate a publisher.

The local archive workflow requires an original, readable archive without macOS download quarantine. If macOS marked the archive as a download, keep quarantine in place and request the publisher's supported Developer ID-signed and notarized installer. Public installation from a download requires that distribution artifact, its verification instructions and successful testing of the actual download and Gatekeeper path. The local preview archive is for private rehearsal.

## Use a verified local macOS executable

Use this procedure for an Apple silicon executable built and supplied locally by a publisher you already trust. Before any execution, authenticate the publisher and obtain the expected build identity, platform, runtime version and executable SHA-256 through a trusted channel. Keep the executable at its final absolute path in an owner-private directory on local APFS, separate from wallet data. Keep ownership and execute permission with that account. Have an independently trusted verifier compare the file's SHA-256 at that path with the expected value.

After verification, run the exact file with `--version` and compare the result with the expected version. Use that same path for [dedicated Chipnet setup over native BCH stdio](#run-a-dedicated-chipnet-wallet-over-stdio-and-a-bch-peer). The host supplies protected input through the private FIFO and registers the returned `host_launcher.command` and `host_launcher.args` exactly. It verifies the file again at that path immediately before each direct launch. Stop if the file, version, platform or registration differs from the expected one.

Keep Gatekeeper and quarantine protections in place. If macOS marks the file as a download or blocks execution, stop and follow the publisher's supported [signed and notarized installation procedure](#install-from-the-repository-url). For a managed archive, follow the [archive installation procedure](#install-and-connect-to-a-local-host).

## Install a verified Linux executable

Use a compatible x86-64 build supplied by a publisher you trust on Ubuntu 24.04 LTS. Run it under the Linux account that will own the wallet and run the local MCP host.

### Use a standalone executable

If the publisher supplied the `olivine` executable directly, place it at its final absolute path in an owner-private directory. Obtain the expected executable SHA-256, platform and version through a trusted channel. Before running the file, use an independent trusted verifier to check its SHA-256 at that exact path. Give only the owning account permission to execute it, then run that file with `--version` and compare the result with the expected version. Use the same verified path for setup and MCP registration. Keep the wallet in a separate owner-private directory.

The [native BCH stdio path](#run-a-dedicated-chipnet-wallet-over-stdio-and-a-bch-peer) uses that executable with the Linux loader and system libraries. The host provides protected input and permitted TCP access to the selected BCH peer. This path needs no archive extraction or shell launcher. Guided terminal setup and optional HTTPS have separate platform requirements.

### Extract a verified Linux archive

This procedure expects a gzip archive containing only the `olivine` executable. Obtain the expected version and the two SHA-256 digests through a trusted channel. Set `ARCHIVE` to the archive’s absolute path, `ARCHIVE_SHA256` to the archive digest and `EXECUTABLE_SHA256` to the executable digest.

```sh
(
    set -eu
    umask 077
    install_dir=$(mktemp -d "$HOME/.olivine-install.XXXXXXXX")
    staged="$install_dir/olivine.tar.gz"
    cp -- "$ARCHIVE" "$staged"
    archive_hash=$(sha256sum < "$staged")
    test "${archive_hash%% *}" = "$ARCHIVE_SHA256" || {
        printf '%s\n' 'Archive checksum mismatch.' >&2
        exit 1
    }
    test "$(tar -tzf "$staged")" = olivine || {
        printf '%s\n' 'Unexpected archive contents.' >&2
        exit 1
    }
    executable="$install_dir/olivine"
    tar -xOzf "$staged" olivine > "$executable"
    executable_hash=$(sha256sum < "$executable")
    test "${executable_hash%% *}" = "$EXECUTABLE_SHA256" || {
        printf '%s\n' 'Executable checksum mismatch.' >&2
        exit 1
    }
    chmod 700 -- "$executable"
    "$executable" --version >&2
    printf '%s\n' "$executable"
)
```

Compare the displayed version with the expected version. Keep the printed absolute executable path available for the local MCP launcher. Use an explicit, separate wallet directory. Follow the [Linux read-and-receive setup](../README.md#try-the-linux-development-build) or [provision a dedicated payment wallet](#provision-a-dedicated-payment-wallet).

For repeat setup, check the existing executable at that same owner-controlled path against the trusted executable SHA-256 before running it. Reuse it when the digest and platform match. Preserve a changed or incomplete install and resolve the mismatch before choosing a replacement.

### Install a verified Linux USTAR package

An already trusted Olivine executable can install a compatible uncompressed x86-64 Linux USTAR package directly. Obtain the archive and its expected SHA-256 through the publisher's trusted verification channel. The archive includes the executable, documentation, `BUILD-INFO.txt` and `FILE-SHA256SUMS`. Use an absolute destination under an existing owner-private directory.

```sh
"$TRUSTED_OLIVINE" setup install --archive "$ARCHIVE" \
  --sha256 "$ARCHIVE_SHA256" --destination "$INSTALL_DIR"
```

Use the executable path in the JSON response. Repeating the operation verifies and reuses the same install. This step uses the Rust installer and the Linux filesystem. Obtain and verify the first executable through your trusted distribution channel before using it to install a package.

## Install and connect to a local host

The following steps use the verified local preview archive. Keep the installation, owner interface and local MCP host under the same macOS account.

1. [Verify and extract](#install-alongside-your-data) a trusted initial copy if a compatible Olivine executable is absent. Use it to run `setup install --archive ABS --sha256 HEX --format text`, replacing `ABS` with the quoted absolute archive path and `HEX` with the trusted digest. It prints the exact path of the managed executable.
2. Use `setup onboard --directory ABS --client NAME` to prepare the wallet and provision a separately revocable read-and-receive client. On macOS, use `--passphrase-stdin` with the protected FIFO described below. For an already unlocked wallet, `setup connect --directory ABS --client NAME` provisions that client directly.
3. In a compatible local host, choose **STDIO** and an available name. Use the returned executable path and its exact arguments as separate values. Leave environment and working directory empty. [Register and verify the connection](MCP.md#register-a-local-mcp-host)

A fresh guided wallet uses Mainnet and **Owner Approval**. `setup onboard` supports `--discover-peers`, `--offline` and `--peer IP:PORT`. The public discovery option uses DNS and ordinary BCH connections to select a peer. Olivine verifies headers from its checkpoint and scans the full starting block at the verified tip of a newly created connected wallet. If the scan continues after onboarding, the authority reports its verified height when available.

Repeat `setup onboard` with the same wallet directory and client name to reuse the original read-and-receive grant, scan history and payment mode. On macOS use `--passphrase-stdin`. Stop the authority before passing `--peer` or `--offline` for a different route. Without either flag, onboarding reuses the saved choice. [Funding readiness](#check-a-previously-issued-funding-address), [payment access](#connect-a-client-for-owner-approved-payments) and [Yolo Mode](#enable-yolo-mode-for-a-dedicated-wallet) require their own checks. Keep passphrases and credentials out of host configuration, prompts and logs.

To connect an offline Mainnet wallet on macOS, choose **Management → Manage a Named Wallet…** and select **Find and Save a BCH Peer**. Enter the wallet's vault passphrase. Olivine saves the discovered peer, restarts the local authority and locks the wallet before reporting the result. For the Linux terminal workflow, use `setup onboard --discover-peers` with the existing directory and client. Olivine scans from the wallet's original coverage and reuses the saved peer on reopen.

`setup install` checks the separately supplied digest, reads the bounded uncompressed USTAR archive in Rust and verifies the package layout and bundled inventory before publishing one install. It uses macOS `/usr/bin/xattr` to read quarantine metadata and refuses if it cannot check or if the archive is quarantined. The first-copy bootstrap below uses the built-in macOS utilities `xattr`, `/sbin/sha256sum`, `mkdir`, `tar` and `cat` from zsh. The default location is under `~/Library/Application Support/Olivine/installs/` and includes the version and archive digest. Use an existing owner-private parent if selecting an explicit `--destination`. Versions coexist. A changed or ambiguous install is refused and preserved. Keep the trusted archive and digest available for validation and removal. [Managed updates and removal](#managed-updates-and-removal)

On macOS, enter vault and recovery material in an Olivine recovery or management sheet or through an owner-controlled protected FIFO. These inputs leave Terminal settings untouched. Linux also supports hidden terminal prompts with a safe Rust supervisor using base-system GNU `/usr/bin/env`, `/usr/bin/stty` and `/proc/self/status`. FIFO input works on both systems.

### Guided setup results

For automation, `setup install --archive ABS --sha256 HEX` emits JSON by default. Use the returned `executable` value for later commands. An existing compatible installation returns its original path.

Use `setup prepare` for the JSON workflow. When it returns `ownerInputRequired`, use its exact `owner_command` with the indicated input mode. On macOS, `privateFifo` takes a protected FIFO. For a fresh wallet, supply the vault passphrase and its exact confirmation as two length-prefixed fields. For an existing wallet, supply the 16–1024 raw vault bytes through EOF. After the wallet is unlocked, run `setup prepare` again. On `hostRegistrationRequired`, register `host_launcher.command` and its exact `host_launcher.args`. The host starts the executable directly and reuses the entry on reconnect.

The `setup prepare`, `setup authorize` and `setup start` commands return one JSON object with `schema_version: 1`. Read `status` and `next_action` before attempting another step. An operational refusal reports `status: "blocked"`, a stable `code`, a `next_action` and an owner-readable `message`. Invalid command syntax uses exit 2 and the usage diagnostic.

| Status | Next action |
| --- | --- |
| `ownerInputRequired` | Run the returned command with its protected input mode, then prepare again. |
| `ownerReady` | Run prepare again after protected input succeeds. |
| `authorityAvailable` | Run prepare to inspect the wallet and determine its next step. |
| `authorityBusy` or blocked `authorityPending` | Wait for a transition and retry prepare. |
| `hostRegistrationRequired` | Install or reuse the exact generated host entry, check the live connection and authenticate a wallet read. Host discovery and authentication are still `unverified` in this response. |
| Blocked `authorityIncompatible` or `authorityUnverified` | Inspect the selected authority. Preserve its data and resolve the installed version, interrupted startup or recorded stale endpoints before starting another process. |
| Blocked `recoveryRequired` or `clockUnavailable` | Keep the wallet and use its recovery or clock instructions. |

Machine results distinguish `wallet_state`, `authority_state`, `local_grant`, `sync_coverage`, `spend_ready` and the host checks when the observations are available. A new offline authority starts with `network_configuration: "unconfigured"`. A compatible reused authority can report `"unknown"` for its configured endpoint. The authenticated sync tools report the current coverage and spending blocker. Keep that distinction when reporting status.

### Stop, restart and reconnect

`setup start` starts a managed authority locked and can reuse an authenticated, compatible authority for the same wallet. There is no login service. Keep the same explicit `--directory` when one was selected. For commands that take `--client`, keep the same client name.

1. Run `setup stop` for the selected wallet. Wait for `setup status` to report offline. For an explicit foreground `setup serve` authority, also wait for its command to exit. If startup refuses stale endpoints after an abrupt exit, confirm the authority has stopped before running `setup recover-endpoints`. If shutdown or endpoint ownership is uncertain, preserve the files and follow [stale endpoint recovery](Runtime.md#explicit-stale-endpoint-recovery).
2. On macOS, supply the selected wallet's vault passphrase by FIFO to `setup authorize --passphrase-stdin`. On Linux, `setup onboard` can reuse the wallet and client through guarded terminal input. For existing foreground operation, run the same `setup serve` command and pass the vault bytes by FIFO to `setup unlock`. [Clock and wake recovery](#restart-if-clock-is-unavailable-after-wake)
3. Keep a responding bridge. If its transport closed, reconnect or open a fresh host session with the verified launch entry. Check the expected wallet and account with authenticated reads before replaying the original request with the same method, key and arguments. [Host reconnect](MCP.md#reconnect-revoke-and-stop)

### Managed updates and removal

Install a reviewed update side by side. Stop the old authority and wait for it to exit. Check compatibility with the stored wallet, header format and selected chain rules. Start and unlock the same wallet with the new executable. Include the selected peer in `setup start` if you use one. From the new installation, use `setup launcher --client NAME --format json` with the same wallet and existing client. Use `mcp` for the default client. Confirm that the old host entry is yours, then replace its command and full argument array with the returned values. Authenticate and confirm the same wallet after reconnect. Keep the old installation until the replacement works.

After stopping the authority and removing or disabling the host entry that names an old install, use `setup uninstall --archive ABS --sha256 HEX` with the original verified archive and the same explicit destination if one was used. It validates the exact installation inventory and moves it to a retired sibling. Wallet state and recovery data remain in their separate locations. A changed install is preserved for inspection.

## Choose where files live

Use macOS Application Support for application-managed files on local APFS. Use Documents for files you explicitly save and manage. Create the installation parent for the explicit-path examples below. The app or guided setup prepares the wallet catalog on first use.

```zsh
(umask 077; mkdir -p "$HOME/Library/Application Support/Olivine/installs")
```

```text
~/Library/Application Support/Olivine/
  installs/local-build/          executable, build identity and shipped documentation
  Private/                      owner-only live data for a fresh layout
    wallets/                    catalog used by the app and guided setup
      .monitor-inbox/           paired offers and updates
      .monitor-outbox/          queued signed recovery proofs
      .monitors/                monitor profiles and protected recovery vaults
      default/                  default guided wallet setup
        profile                 selected network
        headers.dat             contextual header store
        headers.dat.lock        header writer lock
        wallet/
          wallet.oliv           encrypted wallet state
          owner.bootstrap       protected owner credential
          wallet.lock           wallet writer lock and endpoint record
          owner.sock, agent.sock  local endpoints while the authority runs
        clients/mcp/            one named integration
          enrollment            retained enrollment intention
          connection            public connection binding
          credential            protected integration credential
    Olivine Pairing/            default pairing on first setup
    Owner Handoff State/        pairing selection and enrollment records
~/Documents/Olivine/             owner-created, only when saving files
  checkpoints/                  explicitly exported encrypted recovery checkpoints
  exports/                      selected copies of encrypted recovery packages
  reports/                      reports you choose to retain
```

On macOS, `setup init --profile mainnet` and the other single-wallet guided commands use `~/Library/Application Support/Olivine/Private/wallets/default` for fresh layouts when `--directory` is omitted. Olivine reuses an existing valid `Olivine/wallets` catalog in place. When both catalog paths exist, Olivine refuses to select one. `Olivine.app` lists named wallets in the selected catalog and keeps its monitor inbox, outbox, profiles and recovery vaults there. For `setup wallet --print-url --directory ABS`, pass the parent of the named setup directories. `setup paths` prints the effective wallet directory, installation parent and suggested Documents location without creating or opening wallet data. Start the authority and owner tools under the intended macOS account. Other platforms require explicit paths.

The macOS account must own the outer `Olivine/` directory. Use a real directory without an ACL or group or other write permission. Mode `0755` is suitable for this container. Fresh default initialization creates the container if needed, then creates the owner-only `Private/` and `wallets/` directories with mode `0700` and one setup with `wallet/` and `clients/` children. It requires the existing macOS `Library/Application Support` parent. Explicit custom paths still require an existing parent. `setup connect` adds one `clients/NAME/` directory for each explicitly named client and prints the absolute wallet path for the host. Temporary publication and synchronization files stay within their owning stores. Lock files can remain after shutdown. Olivine preserves and refuses directories with unsuitable permissions or ambiguous contents.

Documents is an optional destination for owner-saved files, never the live-state default. macOS can synchronize Documents through iCloud Drive. Keep the live wallet, headers, bootstrap and client credentials on local APFS outside cloud-synchronized folders. Olivine does not detect or qualify cloud synchronization. Creating or using a wallet does not create Documents folders or export anything there automatically. Final checkpoint export requires an explicit output path outside the setup; the older restricted recovery export first writes inside `wallet/`, from which you can retain a protected encrypted copy. [Checkpoint recovery](#recover-a-wallet-from-a-final-checkpoint) · [Restricted recovery packages](#export-and-restore-a-restricted-recovery-package)

Restore always requires an explicit, fresh `--directory` destination; it never replaces the default wallet or makes a restored wallet the default automatically. Keep a verified checkpoint copy in independent owner-controlled storage; a local Documents copy alone does not protect against losing this Mac. Finite-grant exercises and manually retained request receipts are walkthrough material, not extra folders required by normal operation. Keep any such material in one dedicated private test directory. MCP host configuration belongs to the host.

The Mac app supports wallet names of up to 64 bytes in its selected catalog. Its managed processes can use a relative Unix-socket address inside the verified wallet directory when the absolute address exceeds the macOS limit. If a separate `setup start` or `setup serve` invocation reports that the path is too long, select a shorter absolute local `--directory` for that authority. Restoring a backup or recovery words, checking a recovery proof, and reopening through the socket-free authority can use longer owner-private directories. Existing installations and wallets, including earlier `~/Olivine/` layouts, remain supported with explicit paths. No files are moved automatically. Continue using the old path until an intentional stop and recovery/migration procedure is complete; do not create a replacement wallet accidentally by omitting `--directory`. Remove an old installation by its exact `installs/NAME` path, never the whole Application Support or Documents directory. [Removal and data preservation](#remove-an-installation)

## Owner walkthrough

### Open Olivine Wallet on a Mac

Open `Olivine.app` to monitor dedicated accounts in one window. Choose **All Activity** in the sidebar to review activity by network. Use the sidebar’s **Add Agent** button or **File → Add Agent…** to start or resume enrollment. The **Management** menu is available from All Activity, including when the catalog is empty.

Choose **Local Client** when the app includes a verified adapter for the client under this Mac login. Choose the network. A fresh local wallet defaults to **Full delegation** and lets you choose **Require owner review** before creation. Create a separate owner vault. In private, enter your vault password and choose **Show Words**. Write down all 24 words in order, the network, the account path and any BIP39 passphrase. Choose **Continue** or, when resuming, **I Already Have an Offline Copy**.

In **Check Recovery Words**, use your offline copy. Type just the first four lowercase letters of each word. The field advances automatically. For a three-letter word, type all three letters and press Space. Choose a numbered entry to replace it. With **Full Words**, enter all 24 complete words in order, separated by spaces. Switching methods clears your entries. Enter the vault password and any exact BIP39 passphrase from your copy, then choose **Verify Recovery**. Olivine checks the entire copy before you can allow spending.

**Allow Spending** delegates access to the eligible balance and later deposits under the selected wallet review policy. Olivine registers the pinned stdio launcher with the local client after that decision. The client’s conversation preferences are separate from the wallet’s payment review policy. Use **Paired Installation** for the existing verified pairing flow.

Other chats and desktop, command-line, and editor clients can use the same registration under the trusted login. Separate client profiles have their own settings and registrations.

Open **Add Agent** again after an interruption. If the wallet is saved, **Retry Registration** verifies the existing entry or finishes registration for the same wallet. A conflicting entry requires inspection in the client. A successful registration confirms the client entry and an active wallet grant.

For a new local Mainnet wallet, Olivine verifies and saves the starting block before generating the private recovery material. The writer and watch-only monitor independently verify the chain, scan that full block and its successors, and check the current tip through separate public BCH peers. Before showing the first address, Olivine verifies the zero balance and resumes the original receive request and its receipt position through a fresh registered connection. Keep the recovery copy private. Wait for **Ready to Receive** before using the address. When verification is incomplete, the app keeps the address private and retains the original request and starting block for retry. This path requires public BCH peer discovery and TCP port 8333. Earlier offline enrollments keep their configured route and scan history.

A revoked grant is unavailable even when the previous client entry is still present. Copied account keys and equivalent access under the same Mac login can survive revocation.

After **Done**, select **Local Agent Wallet** in the sidebar. Its watch-only profile and the permissions report from registration reopen with the owner vault locked. The activity pane shows chain coverage and leaves the balance unavailable until it has verified chain data.

The local wallet writer updates the monitor’s signed grant reports and delivers receipts for payments it admitted. The monitor attributes a payment only when the receipt matches its own verified chain activity. The writer can recreate a missing receipt from its saved payment history. The monitor can reopen with its retained reports and receipts while the writer is stopped. Account shows when the last authenticated report becomes stale. Chat review remains **Unreported** until a signed preference is available.

Keep the app at its configured path when replacing it with a verified newer build. In **Add Agent**, review the selected and replacement versions and replacement digest, then enter the vault password to approve. Olivine closes the authenticated previous writer when needed and retains the original wallet, launcher, grant and durable operation history. Reconnect open client sessions to the selected build. Preparations that can be proven unsubmitted close on shutdown or restart. Admitted or uncertain work remains in the journal for reconciliation.

Select an account and use the toolbar to switch between **Activity**, **Account** and **Recovery**. In a narrow window, open the current pane’s menu to switch. On Activity, use **Filter Activity** to filter or Command-F to search, and select a transaction row for details. An internal transfer shows the combined change in All Activity and the selected account’s change in its own Activity. The details identify the amount moved between monitored accounts and the network fee when available.

Choose **Remove Monitor…** in **Account** to hide an account from the sidebar and All Activity while keeping its saved history. Choose **Management → Hidden Monitors… → Show in Sidebar** to show the same account again.

For the selected local agent wallet, choose **Management → Stop Access…** and confirm with the owner vault passphrase. Olivine revokes the grant before removing the matching client registration. If registration cleanup remains pending, use **Retry Registration Cleanup** in the same sheet. Account shows the confirmed stop or the last authenticated permissions report. The watch-only monitor and saved history remain available.

Use **Account → Identity → Symbol Color** to change a symbol on this Mac. **Automatic** prefers an unused color, then the least used color. Open **Recovery** to verify a saved backup, import an earlier backup or restore a restricted wallet. Leaving Recovery locks its verification view.

On a local agent account, choose **Recovery → Verify Backup…** or **Restore Restricted Wallet…**. Use the saved owner vault with its passphrase, or enter the original BIP39 words and any seed passphrase. The account supplies the original network and path. Restore creates a fresh named wallet with a separate vault passphrase. It starts locked with no installation grants. On Mainnet, select the restored wallet in **Management → Recover Wallet Funds** to continue with the separate owner recovery process.

If the delegated writer folder is gone, the saved owner vault can still verify the account when the authenticated reservation, completion and registration records are intact. Use the original recovery words if Olivine cannot authenticate those records.

In **Account** and **Recovery**, **Pending Payments** flags a retained signed admission when the monitor lacks a matching verified confirmation in its available history. An admitted payment may still settle after Stop Access or retirement. A missing receipt leaves pending status unknown. The section labels chain coverage separately and stays outside confirmed Activity and balances.

Choose **Recovery → Retire Account…** to stop the local wallet from issuing or returning receive addresses. Keep the monitor to follow existing activity and verify late deposits to addresses already shared. Use **Management → Stop Access…** separately to revoke the grant. If the original installation is unavailable, the last permissions report cannot establish that the grant is revoked. Copied account keys can still spend. Before moving remaining funds, check pending payments and wait for verified coverage in **Recover Wallet Funds**. Confirm the recovery payment separately and review any later deposit before authorizing another.

- Choose **Review Earlier Pairing…** to compare the saved public signing keys and confirm a waiting request. Once the authenticated delivery is available, choose **Add Monitor**. Use **Import Monitor Offer…** for a signed offer you received separately.
- Choose **Manage a Named Wallet…** for local status, recovery words or public Mainnet peer discovery. Select the exact wallet before entering its vault passphrase. Olivine temporarily opens it through a private local pipe and locks it before displaying a successful result. If Olivine cannot confirm the lock, check the named setup with `setup status --directory ABS` and use `setup stop --directory ABS` if its authority is still running.
- Choose **Restore a Restricted Wallet…** to restore into a fresh named setup. Enter 12, 15, 18, 21 or 24 checksum-valid English BIP39 words. Enter the first receive CashAddr if you have it. **Advanced Account Options** accepts the original BIP32 account path and optional BIP39 seed passphrase. For a seed passphrase with line breaks, supply its exact UTF-8 bytes as hex. **Vault Passphrase Format** separately supports raw vault bytes as hex. Use **Pair an Earlier Runner Wallet…** for a saved authenticated wallet handoff.

After an interrupted restore or pairing, inspect and retain the named setup. For a pairing retry, reuse the original name and authenticated records. Passphrases and recovery words travel through the local pipe and stay out of command arguments.

Use the existing terminal and authenticated MCP workflows for personal wallet creation, receive requests and payments. To check an interrupted owner payment from the earlier native Wallets window, run `setup wallet --print-url` and open the printed loopback address on the same Mac. For an explicit catalog, pass the absolute path to the catalog containing the named wallet with `--directory`. Open the same named wallet and review its saved payment. Choose **Check or resume this payment** when available. The loopback interface uses the same retained payment journal and operation. Check that operation before starting a new payment.

Build the Apple silicon application bundle from the source root with Xcode 27.3 and Swift 6.4.4. The app and its bundled executable require macOS 27.3 or later. The SwiftUI executable supplies the window and local session adapter. The bundle carries the same Rust executable as the standalone release. The ad hoc signature verifies the local bundle structure and code.

```sh
MACOSX_DEPLOYMENT_TARGET=27.3 cargo build --locked --offline --release --bin olivine
app="Olivine.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
xcrun --sdk macosx swiftc -swift-version 6 -O -whole-module-optimization \
  -parse-as-library -module-name OlivineApp -target arm64-apple-macosx27.3 \
  -file-prefix-map "$PWD=/olivine-source" \
  Packaging/macOS/OlivineApp.swift Packaging/macOS/WalletSession.swift Packaging/macOS/MonitorViews.swift \
  Packaging/macOS/ActivityViews.swift Packaging/macOS/AgentEnrollmentViews.swift \
  Packaging/macOS/LocalAgentView.swift Packaging/macOS/RecoveryWordEntry.swift Packaging/macOS/RecoveryWordEntryView.swift \
  Packaging/macOS/OwnerWalletAccess.swift Packaging/macOS/ManagementViews.swift \
  Packaging/macOS/OwnerRecoveryView.swift \
  -o "$app/Contents/MacOS/OlivineApp"
install -m 0755 target/release/olivine "$app/Contents/MacOS/olivine"
install -m 0644 Packaging/macOS/Olivine-Info.plist "$app/Contents/Info.plist"
install -m 0644 LICENSE THIRD_PARTY_NOTICES.md src/bip39/english.txt "$app/Contents/Resources"
cmp src/bip39/english.txt "$app/Contents/Resources/english.txt"
codesign --force --sign - --timestamp=none "$app"
codesign --verify --deep --strict "$app"
```

#### Bundle a local registration adapter

A distribution that supports local registration includes its reviewed native adapter at `Contents/MacOS/olivine-local-host`. Sign the adapter before computing its SHA-256 digest. Store `{"version":1,"label":"Client Name","sha256":"LOWERCASE_HEX_DIGEST"}` in `Contents/Resources/olivine-local-host.json`, then sign and verify the assembled app. Olivine verifies the sealed bundle and measured native executable before use. The adapter runs under the local login with the validated profile’s `HOME`.

Authenticate the distributor and its exact artifact before opening a supplied app. Use the independently supplied digest for a trusted local handoff. For a public download, follow the distributor’s Developer ID and notarization verification instructions. The ad hoc bundle check verifies local integrity, including the adapter seal.

Each adapter process accepts one UTF-8 JSON request on stdin and returns one reply on stdout. Both frames start with a four-byte little-endian length and can carry up to 16,384 bytes. Close each stream after the frame. The fixed entry name is `olivine`.

- `{"version":1,"action":"read","name":"olivine"}` reads the current slot.
- `{"version":1,"action":"ensure","name":"olivine","entry":{"command":"ABS","args":[...]}}` conditionally creates a missing slot. It may return an exact existing entry. It preserves unrelated settings and refuses a different or disabled entry, extra environment or directory overrides, and concurrent conflicting changes.
- Report `{"version":1,"status":"missing"}`, `{"version":1,"status":"conflict"}`, or `{"version":1,"status":"entry","entry":{"command":"ABS","args":[...]}}`. An internal or client failure exits nonzero. Olivine compares the complete executable and argument array with its pinned launcher and rereads the registration after a successful creation before allowing ordinary connections.

The adapter receives the launcher and its connection pin. The recovery vault, password, recovery words, BIP39 passphrase, account key and MCP credential remain with Olivine. A distribution without the verified adapter continues to support the other enrollment options.

For private Finder delivery, package the signed bundle from the same directory. The recipe stages only the app's signed files and required directories. It uses mode `0755` for directories and executables, mode `0644` for other files, and timestamps of 2000-01-01 00:00 UTC. Choose a new ZIP path for each run.

```sh
(
  set -eu
  umask 022
  export LC_ALL=C TZ=UTC
  unset ZIP ZIPOPT
  app="$PWD/Olivine.app"
  archive="$PWD/Olivine-macOS-arm64.zip"
  test ! -e "$archive"
  /usr/bin/codesign --verify --deep --strict "$app"
  stage="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/olivine-package.XXXXXXXX")"
  trap 'rm -rf -- "$stage"' EXIT

  bundle="$stage/Olivine.app"
  /usr/bin/install -d -m 0755 "$bundle/Contents/MacOS" \
    "$bundle/Contents/Resources" "$bundle/Contents/_CodeSignature"
  /usr/bin/install -m 0755 "$app/Contents/MacOS/OlivineApp" \
    "$app/Contents/MacOS/olivine" "$bundle/Contents/MacOS/"
  /usr/bin/install -m 0644 "$app/Contents/Info.plist" "$bundle/Contents/"
  /usr/bin/install -m 0644 "$app/Contents/Resources/LICENSE" \
    "$app/Contents/Resources/THIRD_PARTY_NOTICES.md" "$app/Contents/Resources/english.txt" "$bundle/Contents/Resources/"
  /usr/bin/cmp "$app/Contents/Resources/english.txt" "$bundle/Contents/Resources/english.txt"
  if test -f "$app/Contents/Resources/olivine-local-host.json"; then
    /usr/bin/install -m 0755 "$app/Contents/MacOS/olivine-local-host" "$bundle/Contents/MacOS/"
    /usr/bin/install -m 0644 "$app/Contents/Resources/olivine-local-host.json" "$bundle/Contents/Resources/"
  fi
  /usr/bin/install -m 0644 "$app/Contents/_CodeSignature/CodeResources" \
    "$bundle/Contents/_CodeSignature/"
  /usr/bin/codesign --verify --deep --strict "$bundle"

  cd "$stage"
  /usr/bin/find Olivine.app -exec /usr/bin/touch -t 200001010000 {} +
  /usr/bin/find Olivine.app -print | /usr/bin/sort | /usr/bin/zip -X -q "$archive" -@
  /usr/bin/shasum -a 256 "$archive"
)
```

In Finder, double-click the ZIP, then drag `Olivine.app` to Applications.

Run the Mac presentation tests from the source root with `swift test --package-path Packaging/macOS --scratch-path "$PWD/target/mac-swift-tests"`.

### Enroll a new dedicated account from the Mac

Use **Add Agent** with an independently trusted isolated installation. Copy the public pairing request from its private chat and paste it into Olivine. A local display name and platform label help organize monitors. Keep the 24-word profile or select an optional BIP39 passphrase and custom account path. A dedicated account requires a hardened final path component. Existing recovery and normal wallet creation support their original paths.

Write the recovery words down privately. Olivine checks words from your copy and reopens its encrypted backup to verify both address branches and the reserved first address. **Allow Spending & Copy Message** grants access to eligible BCH in the dedicated account, including later receipts. If your installation supports authenticated review, you can ask it to require a private chat decision for each payment. Paste the encrypted message into the original chat and return the signed reply. Olivine withholds the receive address until it verifies the reply, matching current chain coverage and any shared grant expiry. **Finish Later** keeps your progress. If the request expires before spending access is allowed, paste a fresh request from the same installation and verify the same backup again.

**Ready to Receive** confirms completion of this enrollment on the Mac. For the first deposit, ask the installation to verify the current funding address in the original private chat. **Recorded Addresses** in Account shows the original and derived addresses for inspection. The installation can finish its own funding checks before the Mac accepts its reply and completes its independent scan. Wait for both checks before funding.

An installation may already have spending access when its reply is missing. **Copy Again** copies the saved activation. Removing a monitor or revoking an Olivine grant cannot invalidate an installed signing key. A separately locked **Recovery** tab can verify the saved backup and restore a restricted owner wallet. To refresh reported permissions or attribute an outgoing payment, paste the installation’s signed report in **Account**. [Trusted installation contract](AgentRuntime.md#mac-first-enrollment)

### Monitor an installation from Olivine Wallet

An owner-authorized setup integration can deliver the initial monitor and encrypted recovery backup together. After independently pairing the devices and configuring [private HTTPS delivery](Runtime.md#deliver-a-monitor-and-its-recovery-proof), the integration retains the original receive operation and calls `setup monitor-recovery-enrollment` with the private setup, pairing and outbox directories, installation and enrolled client names, original operation ID, and exclusive receive and change bounds. It supplies the wallet unlock through `--stdio-unlock-fifo` with the existing embedded chain options.

With `--approved-plan` omitted, the command returns a JSON preview with status `awaitingOwnerApproval` and does not issue records or contact the service. The trusted integration compares the preview to its independent owner authorization for this recovery enrollment. It checks the network, wallet, HD account and generation, original operation and receive index, enrolled client, paired signing and backup recipient keys, and service URL and certificate trust. The preview identifies keys and service settings by SHA-256. `service_ca_sha256` is `null` for system trust. The plan digest binds the approved details but does not establish consent. Keep it and the protected unlock inside trusted setup and require the separate recovery authorization before invoking the command with `--approved-plan`.

Close the authenticated stdio session before running the same invocation with the internally retained approved digest so setup can briefly open the wallet authority. The command retains the original signed account offer and words request, exports the encrypted backup for the paired owner, and sends both deliveries over verified HTTPS. `monitorRecoveryDelivered` means both uploads were acknowledged and later monitor updates enabled. It carries the same `plan_sha256` and no funding address. After interruption, retry with the same approved digest, private directories and receive operation. The retained requests and sealed records are reused. The owner uses **Add Monitor** and verifies the delivered backup under the Mac's separately unlocked **Recovery** tab. The integration keeps any plan comparison and retry out of the owner's terminal and out of chat. The backup can still be exported separately for independent owner storage.

For an install that can stay running while the owner uses Recovery, append `--wait-for-proof-seconds N` to the approved invocation, with `N` from 1 to 900. The wallet authority closes before waiting. After both uploads are acknowledged and monitor updates are enabled, the command polls the approved HTTPS mailbox for its original signed request. The schema version 1 result is `wordsVerified` with `plan_sha256` and `proof`, or `wordsProofPending` with `plan_sha256` when the wait expires. Both exit successfully. TLS, mailbox response and proof verification failures exit unsuccessfully without either result. Trusted setup keeps the proof private and uses the existing funding readiness check separately. A pending result leaves the original request available for a retry with the same approved plan.

#### Separate export and delivery

Set up the [authenticated backup handoff pairing](Runtime.md#private-backup-handoff) and retain the original installation receive request. On the installation, use protected vault input to export a public HD offer into an existing private outbox. The bounds are exclusive and must cover addresses already issued on both branches. Use the actual named client to include its effective grant.

```sh
olivine setup monitor-offer --directory "$WALLET_DIR" \
  --pairing-directory "$PAIRING_DIR" --outbox "$OUTBOX" \
  --installation "$INSTALLATION_NAME" --client "$CLIENT" \
  --operation-id "$RECEIVE_OPERATION" --receive-end "$RECEIVE_END" --change-end "$CHANGE_END"
```

With [private HTTPS delivery](Runtime.md#deliver-a-monitor-and-its-recovery-proof) configured, publish the original offer together with its signed recovery words request. The default Mac app checks the signed records against the saved pairing and offers **Add Monitor** under **Management → Review Earlier Pairing…** in All Activity. To enable automatic later updates, the owner or trusted local setup integration runs this once on the installation after publishing the enrollment:

```sh
olivine setup enable-monitor-delivery --directory "$WALLET_DIR" \
  --pairing-directory "$PAIRING_DIR" --offer "$OUTBOX/monitor-offer" --client "$CLIENT"
```

Use absolute paths, the exact original offer sent to the Mac and the same enrolled client. Registration uses the saved private pairing while the vault can stay locked. The running wallet authority prepares, sequences and sends later grant reports and receipts for that client's admitted payments. [Delivery and retries](Runtime.md#deliver-later-monitor-updates)

For compatible private file delivery, use the wallet catalog's owner-only `.monitor-inbox`. The inbox contains the offer as `monitor-offer` and the raw, separately issued [signed recovery words request](#prove-that-recovery-words-reproduce-a-receive-address) as `words-request`. Deliver both files with mode `0600` under a directory with mode `0700`. After the records match each other and the saved device pins, the installation appears under **Management → Review Earlier Pairing…**.

For deliberate import from All Activity, choose **Management → Import Monitor Offer…** and select the private offer and independently pinned pairing. Compare the full original receive CashAddr and network from the installation. A paired Mainnet delivery uses public peer discovery. For a manually imported monitor or a Chipnet monitor, set a permitted numeric BCH peer for that network. The Mac verifies chain data independently of the installation.

Activity covers Olivine's supported receive and change indices from the bundled network checkpoint. On reopening, it displays the saved balance or subtotal and block while it checks the current chain. A paired Mainnet monitor retries discovery while open and can switch to another verified peer after a disconnect. A peer you select remains pinned. Coverage depends on verified headers and block bodies, supported network rules and the local history store limits.

During catch-up, Activity shows the selected header height and the last scanned block on that branch. The first balance and transaction list appear after the scan reaches the selected tip. If a previous scan completed, its balance and transactions stay visible as the last verified view while coverage is rebuilt.

Account shows the source and age of the last authenticated client grant report. An unavailable or stale report cannot establish present permission. The trusted local host can report its own review preference using `setup monitor-review` and the named client's exact launcher connection pin. Use `unavailable` when the host cannot establish the setting. A missing preference or conflicting signed preferences from the same UTC second display **Unavailable**. A later matching report can establish the preference again. Review preference is informational and leaves the wallet policy, client grant and owner approval decisions untouched. [Trusted host input](Runtime.md#deliver-later-monitor-updates)

For manual permission delivery, export another offer for the same account, first receive request and named client to a fresh outbox. Supply `--review-preference ask` or `--review-preference default` with `--client` only when the trusted installation knows the setting. Deliver the signed offer at `.monitor-inbox/permissions` or use a [manual sealed monitor update](Runtime.md#deliver-later-monitor-updates). The Mac adopts a matching report under its freshness rules and retains it across restarts.

An outgoing transaction appears when the chain confirms it. The Mac names the installation when a matching authenticated receipt supports the transaction ID and payment values it independently observed. For manual receipt delivery, export the receipt using the original monitor offer and the named client's admitted payment operation. Send it as a manual sealed monitor update or place it at `.monitor-inbox/receipts/TXID`, using the full lowercase transaction ID displayed in Activity as its filename. For deliberate import, choose **Import Payment Receipt…**.

```sh
olivine setup monitor-receipt --directory "$WALLET_DIR" \
  --pairing-directory "$PAIRING_DIR" --offer "$OUTBOX/monitor-offer" \
  --outbox "$RECEIPT_OUTBOX" --operation-id "$PAYMENT_OPERATION"
```

Use the Recovery tab to retain a separately protected copy of the BIP39 backup and its exact seed passphrase, if any. Olivine verifies the account path and reproduces the original request before returning a proof compatible with `backup-handoff verify-words`. Return the proof through the paired channel. Use the recovery vault passphrase to verify the retained backup again or to create a fresh, restricted owner wallet. Activity and Account remain accessible while Recovery is locked. Continue to apply the [funding readiness checks](#check-a-previously-issued-funding-address) before sharing the address.

For a paired monitor, choose **Recovery → Use Saved Encrypted Backup…** to use an existing owner-saved copy. Select `backup.oliv` inside the saved backup folder, with its authenticated request and save record still present. Enter the separate recovery code and set a local recovery vault passphrase. Olivine verifies the saved file against the original monitored receive request. After verification, the local recovery vault is enough to verify again or restore a fresh, restricted wallet. The recovery code stays separate and the words entry remains available.

Successful Recovery verification for a monitor enrolled through the paired inbox also queues the signed words proof under the private wallet catalog. The configured private delivery adapter reads `.monitor-outbox/SOURCE_PIN/REQUEST_SHA256`, where `SOURCE_PIN` is the lowercase hexadecimal compressed installation key and `REQUEST_SHA256` is the lowercase SHA-256 of the exact raw signed `words-request` bytes. The owner-only file contains the existing 194 lowercase hexadecimal proof digits followed by a line feed. Route it only through the authenticated channel for that installation and request. The issuer uses `backup-handoff verify-words` with its original request values and the proof digits. The queued file survives app restarts, and a successful retry for the same request retains the same bytes. Queueing alone establishes local verification. Delivery and issuer acceptance require separate evidence.

### Pair an ordinary owner wallet before funding

Start with a fresh English BIP39 agent wallet and its first retained receive request. Establish and verify the two device pins and the owner recipient card using the [private handoff setup](Runtime.md#private-backup-handoff). Stop the source authority and run `setup pair-wallet-offer` with the source setup, pinned pairing directory, owner recipient card, private outbox and first receive operation ID. Provide the vault passphrase through protected FIFO input. Choose exclusive `--receive-end` and `--change-end` bounds that cover existing watches and leave room for both installations. The source commits its planned range before exporting any copy of the keys.

Deliver `ordinary-pair-offer` and `ordinary-pair-package.oliv` through a private channel. Keep the recipient recovery key separately protected on the owner device. In the Olivine monitor, choose **Management → Pair an Earlier Runner Wallet…** and choose the private inbox, the owner pin directory, a new vault passphrase and a separate acknowledgment destination. Select the owner's own route under **Chain connection**. A Chipnet wallet can use a specific Chipnet peer or work offline. Enter the full first receive CashAddr from the independently retained original request. Olivine derives that exact receive child again, reopens the owner vault and signs `ordinary-pair-ack`. The runner uses `setup pair-wallet-verify` with the original offer and returned acknowledgment before sharing the address for funding. Retry with the original wallet name and pairing records. The offer is bound to that owner wallet.

Each installation keeps its own wallet and recovery identities, password, address issuance, grants and payment history. Both watch the same authenticated receive and change ranges. Each device issues within its own alternating indices and uses its own BCH connection. Running out of addresses in a lane requires a deliberate new wallet or recovery plan. Another device can still hold the shared seed after local grant revocation, so never reassign an offline device's lane. Use an encrypted recovery export for restricted disaster recovery. The final checkpoint transfer workflow is available for wallets with one writer.

### Run the foreground walkthrough

This foreground rehearsal uses two Terminals. For everyday setup, follow [the managed installation](#install-and-connect-to-a-local-host). For the rehearsal, [prepare the parent directories](#choose-where-files-live) and use a local private archive, a local stdio MCP host under the same macOS account, and a separate owner-controlled location for a verified checkpoint copy. Pick fresh, distinct paths for the installation, wallet, and restore. Keep this disposable wallet and its addresses permanently unfunded. The walkthrough uses Mainnet with the offline peer setting `127.0.0.1:0`. Keep passphrases, seeds, credential files, and recovered artifacts out of host prompts, screenshots, logs, and reports.

1. [Verify and install the archive](#install-alongside-your-data). Match its SHA-256 against the separately supplied digest. Compare the installed `BUILD-INFO.txt` archive revision and executable SHA-256 with the supplied record, then check the executable's `--version`. A documentation revision can preserve the same runtime version. If macOS blocks launch, keep system protections enabled and stop.
2. [Create the dedicated wallet and connect the host](#set-up-a-dedicated-wallet). Check that the authority starts locked before entering the passphrase in the owner Terminal. After unlock, expect an accepted clock and an active receive grant. In the host, call [the discovery and coverage methods](MCP.md#inspect-status-and-coverage). Expect the new wallet and account, incomplete coverage, unavailable balances and blocked spending.
3. [Exercise a receive-only client offline](MCP.md#exercise-a-receive-only-client-offline). Retain the original method, IDs and request key privately before calling `create_receive_request`. Repeat with the exact inputs and check that the operation ID and raw address match. Use `get_operation` to check the retained result. Keep the original inputs for the restart and leave the address unfunded.
4. [Observe a separate finite grant expire](#observe-a-finite-grant). Keep the guided receive grant and its bridge in service for the next step. The finite-grant check uses owner status.
5. [Rehearse an orderly restart](#rehearse-an-orderly-restart). Record the stopped and locked refusals, then check for the same receive result after unlock. Check that the finite grant still shows its original expiry and is expired. If the host reports a closed transport, start a new host session as needed and record that separately. The [after-wake recovery steps](#restart-if-clock-is-unavailable-after-wake) describe manual stop, start and unlock when the clock guard refuses access.
6. [Revoke the guided receive grant](MCP.md#reconnect-revoke-and-stop) while the host bridge still responds. Expect a structured `unavailable` response from both `list_wallets` and the saved receive replay. Then close the bridge and disable its host entry.
7. [Seal and restore a final checkpoint](#recover-a-wallet-from-a-final-checkpoint). Sealing retires the source. Verify the encrypted copy's digest and restore into the fresh directory. Expect locked startup and restricted recovery after unlock. Activate only after you establish that every other surviving copy is fenced and none advanced past the recorded point. If you cannot establish that, leave the restore restricted. After activation, verify access with a newly enrolled receive client. Revoke this grant while unlocked before closing the bridge and stopping the restored authority.
8. [Retire only the installation](#remove-an-installation). Check that the original and restored wallet directories, client records and separate checkpoints are still present. If a step fails or its result is uncertain, record the public error and stop before any new effect. Preserve the files and use the linked recovery steps. In your observations, record outcomes, elapsed time and friction without wallet identifiers, addresses, request keys or protected material.

## Install alongside your data

Keep the original archive in an owner-controlled local directory and executable installs separate from wallets. In macOS Terminal's zsh, set `ARCHIVE` to the absolute path and replace `EXPECTED_ARCHIVE_SHA256` with the 64 lowercase hexadecimal digits supplied through your trusted channel. Choose an unused `INSTALL_DIR` for this archive, even when its version string matches a previous build. Keep paths with spaces quoted.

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
  if ! attributes=$(/usr/bin/xattr "$ARCHIVE"); then
    builtin print -u2 "Could not read the archive's macOS quarantine metadata. Check that the original archive is readable on local APFS before retrying."
    return 1
  fi
  if [[ $'\n'"$attributes"$'\n' == *$'\ncom.apple.quarantine\n'* ]]; then
    builtin print -u2 'macOS marked this archive as a download. Keep quarantine in place. Ask the publisher for its supported Developer ID-signed and notarized macOS installer.'
    return 1
  fi
  archive_hash=$(/sbin/sha256sum < "$ARCHIVE") || return 1
  if [[ ${archive_hash%% *} != "$expected" ]]; then
    builtin print -u2 'The archive SHA-256 differs from the expected digest.'
    return 1
  fi
  (umask 077; /bin/mkdir -p -- "${INSTALL_DIR:h}") &&
    /bin/mkdir -m 700 -- "$INSTALL_DIR" &&
    /usr/bin/tar -xf "$ARCHIVE" -C "$INSTALL_DIR" &&
    (cd -- "$INSTALL_DIR" &&
      /sbin/sha256sum -c FILE-SHA256SUMS &&
      /bin/cat BUILD-INFO.txt) &&
    "$INSTALL_DIR/olivine" --version || return 1
  OLIVINE="$INSTALL_DIR/olivine"
}

olivine_install && builtin print -r -- "Verified executable $OLIVINE"
```

Continue after the `Verified executable` message. Check `BUILD-INFO.txt` against the version, platform and build details supplied with the archive. `--version` identifies the executable at the path you just ran. Keep the archive and file digests to identify the exact bytes. If the digest differs, obtain the intended archive. If extraction or file verification fails after the directory is created, preserve the failed install for inspection and use a new directory for another verified attempt.

If macOS blocks launch, preserve the files and ask the publisher for the supported Developer ID-signed and notarized installer for this platform. Local launch verifies this rehearsal path only.

## Opt in to a delegated local wallet

Use this mode for a fresh wallet dedicated to one trusted operating-system login. Every client with access to its registration can use the eligible account, including clients that gain access later. The full eligible balance, including future deposits, is within that trust boundary. Other processes running under the same login can reach the same local files. Revocation cannot withdraw copied account keys or equivalent same-login access. Existing guided, protected and remote enrollments keep their own setup and recovery procedures.

Choose an independently verified executable at an absolute path and an absolute, new wallet directory on local storage. Set `EXECUTABLE_SHA256` to the verified executable's lowercase SHA-256 digest. Keep the enrollment at that path. Use `mainnet` or `chipnet` for `PROFILE`. Select `--review owner` to require the owner to decide on each exact payment preview, or `--review full-delegation` to permit submission without an Olivine owner decision. The wallet retains the chosen policy. `--account-path` can select a BIP32 account path with a hardened final component. `--expires-at` can set the grant's expiry as UTC Unix seconds. Supply `--peer IP:PORT` for the selected network if you intend to synchronize. Omitting the peer keeps the initial exercise offline.

```sh
"$OLIVINE" setup local-enrollment-create --directory "$WALLET_DIR" \
  --profile "$PROFILE" --review owner --executable-sha256 "$EXECUTABLE_SHA256"
```

Run owner commands from an owner-controlled process with a pipe on stdin and close the input at the end of the frame. For creation, send three fields in order, each preceded by its unsigned two-byte little-endian byte length. Supply a vault password of 16–1024 bytes, a matching confirmation, and an optional UTF-8 BIP39 passphrase. Send a zero-length third field for an empty passphrase. The owner vault encrypts the entropy for the fresh 24 recovery words and the optional passphrase. The wallet writer receives only the hardened account key after activation and uses a separate local unlock secret.

Use `setup local-enrollment-words --directory "$WALLET_DIR"` with the raw vault password on the pipe to read the recovery words in an owner terminal or owner-operated pipe. Record the words, optional BIP39 passphrase, network and account path on your independent offline recovery copy. For `setup local-enrollment-verify` with the same directory, send three length-prefixed fields with the vault password, words entered from the offline copy, and BIP39 passphrase from that copy. Use raw password bytes without a trailing newline for `words`, `activate`, `stop`, `revoke`, `upgrade` and the local owner payment commands. Keep recovery words, passwords, unlock material and credentials out of arguments, host settings and logs.

After verifying the recovery copy, explicitly confirm delegation. If activation is interrupted after recording consent, use the original vault and directory to resume. The reservation binds one writer location. An interrupted initial snapshot can continue in place when its saved bytes match the reservation. Activation reopens and checks the wallet, grant and receive operation before publishing the unattended writer key. A substituted directory, mismatched file or unresolved temporary wallet write stops activation. Preserve those files and the owner vault for inspection.

Keep an independent encrypted copy of `o/vault` in a mode-0700 owner directory with mode-0600 file permissions. To recover from that copy, open the directory containing the copied `vault` file with `setup local-enrollment-recovery --directory ABS_OWNER_COPY` and the raw vault password on stdin. Capture its four little-endian length-prefixed fields (network, account path, words and BIP39 passphrase) through a private owner-operated output pipe. Use those inputs with the [owner recovery procedure](#back-up-and-restore-recovery-words).

```sh
"$OLIVINE" setup local-enrollment-activate --directory "$WALLET_DIR" \
  --acknowledge-local-spending yes
"$OLIVINE" setup launcher --directory "$WALLET_DIR" --client mcp --format json
```

The launcher returns the executable and exact argument array, including the required connection pin. Use those values in a compatible stdio client. The entry contains no wallet or client secret. The first funding request uses the original reservation and withholds the address until the local owner checks and current funding checks pass. Verify independently that the selected peer and chain are suitable before funding. Setting up or qualifying a particular client remains a separate step. [Use the delegated registration](MCP.md#use-a-delegated-local-registration)

### Restart, revoke or upgrade a delegated wallet

Closing a client leaves the shared writer and the other sessions available. A new client starts or reuses the writer on demand. After a crash, the next connection can recover recorded stale socket endpoints once the old writer has released its locks. If clock acceptance fails after sleep or a clock change, correct the system clock and use the owner stop and reconnect procedure. Keep the same launcher and saved payment requests.

For a planned stop, use `setup local-enrollment-stop --directory "$WALLET_DIR"` with owner input and allow the writer to exit. Close the client sessions if the writer needs to stay stopped, since a later call can wake it. Stop and restart retain the wallet, grant, receipt history, operation journal and admitted liabilities. Provably unsubmitted preparations, including pending approvals, close on shutdown or restart. Look up the original operation after reconnecting and reconcile admitted or uncertain work before preparing a replacement.

Use `setup local-enrollment-revoke --directory "$WALLET_DIR"` with owner input to retire the registration's grant. Revocation and expiry block use by open and new clients. Preserve the wallet and its operation records for reconciliation. Stopping the writer alone leaves the grant in place.

For an upgrade, stop the selected writer before changing the executable. Put the verified, strictly newer executable at the same configured path. Using the new executable and owner input, run the following command with the exact previously selected and replacement digests. Preserve both digests until the result is confirmed. If interrupted, repeat the same command. It completes an unpublished selection or returns the retained approval while that replacement remains selected. A different predecessor, a different target or a downgrade fails. The selection change retains the wallet and grant. Reconnect both clients using the original launcher and fresh stdio sessions.

```sh
"$OLIVINE" setup local-enrollment-upgrade --directory "$WALLET_DIR" \
  --previous-sha256 "$PREVIOUS_SHA256" --executable-sha256 "$REPLACEMENT_SHA256"
```

## Provision a dedicated payment wallet

Run `setup dedicated` from the verified installation when you intend to give one named local client payment access to its own wallet. A wallet created this way starts in **Yolo Mode** (`autonomous`). The named payment grant lets the client spend the wallet’s full eligible BCH, including later receipts, without an Olivine per-payment approval. Use a fresh, absent wallet path under an existing local parent that you control. The wallet, authority and stdio host run under the same OS account.

To create or unlock the wallet, a trusted local caller supplies the vault passphrase as 16–1024 raw bytes through a protected FIFO on standard input, then closes the write end. Keep this material in local custody and out of arguments, environment variables, host settings, conversation and logs. Use the same phrase to unlock later. A retry with the authority already unlocked needs no passphrase input. This example gives the command to that local caller for Chipnet. Select the profile of the intended wallet and peer.

```sh
"$OLIVINE" setup dedicated --directory "$WALLET_DIR" --profile chipnet \
  --client "$CLIENT" --peer "$PEER"
```

Give `--peer` an explicitly selected numeric IP address and nonzero port for the profile. The peer option starts a new authority when needed. Verify the configured route if an authority is already running. For a separately managed authority, omit `--peer`. If setup returns `authorityRequired` with `next_action` set to `startAuthority`, start the authority for the same directory before repeating the command. To use foreground HTTPS for payments, supply an explicitly permitted broadcast endpoint for [Mainnet](Synchronization.md#mainnet-over-https) or [Chipnet](Synchronization.md#chipnet-over-https). A local block directory is receive-only.

Repeat the command with the same wallet directory, profile and client name. Setup checks the recorded wallet identity and recovery generation and retains the original enrollment on retry. It preserves the wallet’s current payment policy. If the owner changes the policy to **Owner Approval**, follow the authenticated approval process for the pending payment. If setup reports a revoked grant or incomplete client records, preserve the files and follow the reported recovery action.

Read the JSON `status` and `next_action` before continuing. At `hostRegistrationRequired`, `local_grant` is `activePayments` and `mcp_authentication` is `unverified`. Check `payment_policy`, `network_profile`, `client` and `expected_identity`. Register `host_launcher.command` with its exact `host_launcher.args` array. Then authenticate real wallet and account reads and refresh the setup observations for `sync_coverage`, `spend_ready` and `spend_blocker`. [Register and verify the MCP connection](MCP.md#register-a-local-mcp-host)

### Run a dedicated Chipnet wallet over stdio and a BCH peer

When the host can connect directly to a BCH peer over TCP, select that peer and a private launch FIFO. The MCP host must support an executable plus an argument array. MCP and the wallet authority run inside one Olivine process, and Olivine uses its native Rust BCH peer transport for synchronization and relay. The example selects Chipnet. For Mainnet, use `--profile mainnet` and select a Mainnet peer.

```sh
"$OLIVINE" setup dedicated --directory "$WALLET_DIR" --profile chipnet \
  --client "$CLIENT" --peer "$PEER" --stdio-unlock-fifo "$UNLOCK_FIFO"
```

Use the [protected unlock procedure](#launch-a-socket-free-chipnet-receipt-authority). The returned command is the Olivine executable itself. Register the full argument array as separate arguments. The launcher opens the enrolled wallet and starts its peer connection. Verify identity, scan coverage and the spending blocker through authenticated MCP before funding. If the peer is unavailable, resolve TCP access for the selected peer before funding.

To follow incoming payments in the terminal while using the socket-free authority, add `--follow-receipts` to that launcher’s arguments. Display or consume the process’s standard error stream for the human-readable receipt feed. Standard output remains MCP protocol traffic. The monitor uses the same authenticated wallet receipt feed as `list_incoming_payments` and closes when the stdio launcher exits.

EOF on MCP stdin closes the launcher and its authority. Confirm it has exited before restarting or making owner changes. With the same directory, client, peer and launch FIFO, `setup launcher` returns the existing entry as JSON and `setup revoke` revokes the named client through the protected owner flow.

### Discover a native peer for a new Mainnet wallet

When the host permits ordinary DNS and outbound BCH connections to public nodes on TCP port 8333, it can opt into `--discover-peers` on dedicated Mainnet stdio setup. Use the same protected input as explicit-peer setup.

```sh
"$OLIVINE" setup dedicated --directory "$WALLET_DIR" --profile mainnet \
  --client "$CLIENT" --stdio-unlock-fifo "$UNLOCK_FIFO" \
  --discover-peers --scan-start current
```

Olivine uses the system resolver and the [published BCHN Mainnet seed list](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/v29.2.0/src/chainparams.cpp#L190-L207) to find public candidates. It checks a candidate with the native protocol and a nonempty contextual header batch. The returned registration contains the selected numeric `--peer`. The wallet retains that peer for verification, block scanning and payment relay. Discovery refuses an existing wallet without a retained discovery result. If you selected your own peer, continue to use its explicit `--peer`, including on a private network.

With the saved public discovery registration, a failed transaction announcement connection can trigger a bounded search for another public receipt peer. Olivine verifies Mainnet checkpoint descendants on that connection before counting it online. This leaves the registered peer in charge of chain acquisition and relay. The terminal receipt follower and authenticated incoming receipt monitor report the live receipt connection and any observation gap. For first funding, also verify the relevant owner recovery proof, current wallet scan and [independent matching tip](#corroborate-a-discovered-mainnet-tip).

The launcher verifies the selected chain and scans the full block through ordinary synchronization. Before first funding, compare the selected and scanned tip against an independent Mainnet source, confirm coverage and verify the owner's paired recovery evidence. If the host cannot run or permit discovery, supply its approved numeric peer explicitly.

If an enrolled discovery peer stops serving requests and the wallet cannot make progress, the trusted local host can close the original stdio process and retry discovery on the same wallet. Use this retry only when the host has retained the active discovery choice. Keep explicit peers and registrations of unknown origin pinned. Pass the saved discovery peer as `--retry-discovered-peer` together with `--discover-peers`, the same directory, client and launch FIFO. Supply the original vault passphrase through that FIFO. Olivine checks the original client and replaces the saved peer only after a distinct public candidate supplies a current, contextually verified Mainnet tip. Register the returned `host_launcher` and wait for ordinary verified block scanning and a live receipt monitor. Corroborate the new wallet peer’s tip independently before funding. The wallet history, receive requests and client grant carry forward.

If the replacement reply is interrupted, use the same private FIFO for the existing-registration lookup. It checks the saved peer and active grant offline, then returns the command and argument array as JSON. This lookup uses the wallet’s normal unlock and shutdown bookkeeping. Provisioning and enrollment belong to dedicated setup.

```sh
"$OLIVINE" setup launcher --directory "$WALLET_DIR" --client "$CLIENT" \
  --stdio-unlock-fifo "$UNLOCK_FIFO" --discover-peers
```

### Set up a dedicated Chipnet payment wallet over HTTPS

For a fresh dedicated Chipnet wallet using an explicitly selected [HTTPS route](Synchronization.md#chipnet-over-https), use the four HTTPS options and a private launch FIFO. Use a supported [Linux HTTPS profile](Synchronization.md#https-reader-requirements). Supply the wallet passphrase on protected stdin for setup, and use the FIFO for each subsequent stdio launch.

```sh
"$OLIVINE" setup dedicated --directory "$WALLET_DIR" --profile chipnet \
  --client "$CLIENT" --stdio-unlock-fifo "$UNLOCK_FIFO" \
  --https-tip "$TIP_URL" --https-headers "$HEADERS_URL" \
  --https-block "$BLOCK_URL_TEMPLATE" --https-broadcast "$BROADCAST_URL"
```

This enrolls the named payment client directly. In a new wallet, that client can spend the full eligible balance, including later deposits, until revoked. Register the returned executable and exact argument array. Confirm wallet and account identity through authenticated MCP, then check current verified scan coverage and the spending blocker before funding. Complete coverage on an empty wallet can still report insufficient funds.

Repeat setup with the same wallet directory, client and protected input to reuse the original grant. An existing read-and-receive grant retains its scope, and a revoked grant stays revoked. Use the [protected unlock procedure](#launch-a-socket-free-chipnet-receipt-authority) for FIFO ownership, permissions and process shutdown.

For a dedicated Mainnet payment wallet, use `--profile mainnet`, independently operated [Mainnet tip and header sources](Synchronization.md#mainnet-over-https), and an explicitly permitted Mainnet `--https-broadcast` endpoint. Keep all four options in the trusted launcher's registration. Omit the broadcast option for a [receive-only Mainnet setup](#monitor-a-mainnet-wallet-over-socket-free-https).

On a new dedicated stdio wallet, `--scan-start current` opts into a shorter first scan with a live BCH peer or HTTPS route. Olivine verifies headers from its bundled checkpoint, saves the selected live height and hash, and scans the entire first block. Wait for current coverage before requesting the first funding address over a payment route. A payment-capable authority can export recovery once the starting point is saved. Repeat setup uses the wallet's saved coverage regardless of the option. Restoring keys from a backup scans from the bundled checkpoint.

## Monitor a Mainnet wallet over socket-free HTTPS

Use a private unlock FIFO and the [Mainnet HTTPS routes](Synchronization.md#mainnet-over-https) on a system with a supported certificate policy. The tip and header hosts must be distinct. For an existing wallet, generate a registration for its original named client.

```sh
"$OLIVINE" setup launcher --directory "$WALLET_DIR" --client "$CLIENT" --format json \
  --stdio-unlock-fifo "$UNLOCK_FIFO" --https-tip "$TIP_URL" \
  --https-binary-headers "$HEADER_ORIGIN" --https-block "$BLOCK_URL_TEMPLATE"
```

Stop the previous authority before starting the returned command and arguments. Supply the original unlock bytes through the FIFO. The registration keeps the existing connection and grant. Keep the original registration if you plan to reopen with its native BCH peer. Add `--follow-receipts` to display confirmed receipt updates on standard error alongside the MCP connection.

For a new wallet, use `setup dedicated --profile mainnet` with the same directory, client, FIFO and three HTTPS options. This enrolls a read-and-receive client. By default the body scan starts at the Mainnet checkpoint. Add `--scan-start current` to start the body scan at the verified live tip. Olivine still checks every header from its checkpoint. After scanning the full starting block, it rechecks the tip before allowing the first receive request. This shorter HTTPS scan is available before the wallet has ever had a payment grant. For an existing wallet that needs a new read-and-receive client, use `setup connect --scope receive` with those options and the new client name.

Use `get_sync_status` and `list_incoming_payments` to check verified coverage and connection status. Confirmed receipts describe the blocks already scanned. Spending stays unavailable even for an existing payment grant. `setup funding-readiness` with the same Mainnet HTTPS options returns `paymentRouteUnavailable` without an address.

## Launch a socket-free Chipnet receipt authority

Use this explicit receive-only mode with a fresh dedicated Chipnet directory, one named read-and-receive client and a [local block directory](Synchronization.md#confirmed-blocks-from-a-local-directory). Setup and the returned stdio launcher use the same wallet authority, encrypted state, exclusive writer and authentication as the Unix-socket commands. The authority and MCP bridge are in one process.

Create the launch FIFO in a local mode-0700 directory owned by the wallet OS account. Set the FIFO to mode 0600. A trusted local caller supplies the same protected stdin input as ordinary dedicated setup to run this command.

```sh
"$OLIVINE" setup dedicated --directory "$WALLET_DIR" --profile chipnet \
  --client "$CLIENT" --stdio-unlock-fifo "$UNLOCK_FIFO" \
  --receive-directory "$BLOCK_DIRECTORY"
```

Setup returns the executable and its exact argument array after closing its short-lived authority. Each time the host launches it, the trusted local unlock provider writes the wallet’s 16–1024 raw passphrase bytes to the private FIFO and closes the writer. MCP retains stdin and stdout. Keep the passphrase out of arguments, environment variables, host configuration and logs.

Compare authenticated `list_wallets` and `list_accounts` with `expected_identity`. Read `get_sync_status` and `get_balance` after the local verified scan. The wallet’s stored policy and the client’s scope are distinct. This launch path uses `activeReadReceive`, exposes historical confirmed balances, and disables spending and relay. The scanned tip describes the selected local data.

Close MCP stdin after the connection is active and wait for the launcher process to exit. Its authority confirms shutdown and releases the writer. Reopen with the same launcher, block directory, and protected FIFO input. While this launcher owns the wallet, a second launcher or separate authority cannot acquire its writer. The socket-based owner CLI has no separate endpoint in this mode.

### Connect the existing Chipnet client over HTTPS

After enrolling the read-and-receive client, generate a socket-free launcher for the same wallet and private unlock FIFO. This uses the [Chipnet HTTPS routes](Synchronization.md#chipnet-over-https), including the configured broadcast URL, and the [supported system certificate policy](Synchronization.md#https-reader-requirements). The existing client grant allows wallet reads and receive requests. The launcher command creates no grant and retains the enrolled connection's wallet, account and client binding.

```sh
"$OLIVINE" setup launcher --directory "$WALLET_DIR" --client "$CLIENT" --format json \
  --stdio-unlock-fifo "$UNLOCK_FIFO" --https-tip "$TIP_URL" \
  --https-headers "$HEADERS_URL" --https-block "$BLOCK_URL_TEMPLATE" \
  --https-broadcast "$BROADCAST_URL"
```

The command prints the executable and exact argument array. Stop the previous launcher and wait for its process to exit before starting the new one. Use the same protected FIFO input and verify the wallet and account with authenticated MCP reads. Check `get_sync_status` for verified header and block coverage and `list_incoming_payments` for confirmed receipts.

### Grant socket-free payment access

On an existing dedicated Chipnet wallet already in Yolo Mode, the owner can authorize one named local payment client over the same socket-free HTTPS route. This gives that client access to the wallet’s full eligible BCH, including later receipts, without per-payment approval until revoked. Use a separate name for a payment client when the existing name has a read-and-receive grant. An existing credential retains its original scope.

Stop the launcher and wait for its authority to exit. After the owner approves the named client and spending scope, a trusted local caller supplies the original vault passphrase through the same protected unlock FIFO. The command checks the existing wallet’s policy and enrolls the selected client through the authenticated owner channel.

```sh
"$OLIVINE" setup connect --directory "$WALLET_DIR" --client "$PAYMENT_CLIENT" \
  --scope payments --payment-mode yolo --stdio-unlock-fifo "$UNLOCK_FIFO" \
  --https-tip "$TIP_URL" --https-headers "$HEADERS_URL" \
  --https-block "$BLOCK_URL_TEMPLATE" --https-broadcast "$BROADCAST_URL"
```

Use the returned `command` and exact `args` for the payment client’s stdio connection. Repeating connect reuses the active grant and entry. Use authenticated wallet reads to check the wallet, account, policy and current coverage. With the launcher stopped, `setup status` and `setup revoke` accept the same directory, client, FIFO and four HTTPS options. Provide protected input again for either command. Revocation leaves the wallet and other grants available.

## Set up a dedicated wallet

Use a short absolute path in an existing owner-controlled directory. The wallet authority uses Unix socket paths beneath this directory. For a first offline exercise, substitute a fresh, absent wallet path for the example path, leave the wallet unfunded and select Mainnet. The checkpoint headers are embedded in the executable.

### Authority Terminal

In the Terminal with the verified `OLIVINE` path, define the hidden-input helper and initialize the wallet. The example uses the fresh Mac layout. Use the effective path from `setup paths` for a legacy default or substitute your selected custom path. Open the Mac app once if you need it to prepare the default catalog. The shell starts the foreground authority only if initialization succeeds.

```zsh
WALLET_DIR="$HOME/Library/Application Support/Olivine/Private/wallets/default"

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
WALLET_DIR="$HOME/Library/Application Support/Olivine/Private/wallets/default"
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

Use the host’s tool interface to call `list_wallets` and verify authenticated access. Call `list_accounts` with the wallet ID. Use both IDs for `get_sync_status` and `get_balance`. A fresh offline wallet has incomplete coverage, unavailable amounts and blocked spending. The read-and-receive grant can allocate and replay a raw address through `create_receive_request`. The qualified funding check withholds an address on this route. Leave the exercise wallet unfunded. [First host tool calls](MCP.md#inspect-status-and-coverage) · [Offline receive and replay](MCP.md#exercise-a-receive-only-client-offline)

If the host exposes the bridge’s initialize response, check `serverInfo.version` for the version of the process that answered. A saved command path and a tool list can outlive a running connection. [Check the bridge version](MCP.md#identify-the-responding-bridge)

An existing project with support for project-scoped local stdio servers can use the launch configuration. Keep the dedicated wallet and its protected credential outside the project. If the host retains its previous configuration for the session, save and enable the intended entry, then open a fresh host session. After a disconnect, follow the reconnect steps and verify with an authenticated read before replaying a request. [Connection troubleshooting](MCP.md#reconnect-revoke-and-stop)

### Connect a client for owner-approved payments

The default scope for a new client is `receive`, which permits inspection and receive requests. If you want a client to prepare, request submission of, or cancel a payment, enroll it explicitly under a new name while the wallet is unlocked and its payment policy is `approvalRequired`.

```zsh
"$OLIVINE" setup connect --directory "$WALLET_DIR" --client payments --scope payments
```

Register the returned command and arguments in the host’s [STDIO entry](MCP.md#register-a-local-mcp-host). The wallet's current mode governs every payment grant on the wallet. Keep Owner Approval enabled if any payment client should remain approval-only. A client name keeps its original scope. To change a client's access, revoke it and enroll a different name with the intended scope, then replace the host entry. [Review and decide a payment](MCP.md#request-and-approve-a-payment)

### Enable Yolo Mode for a dedicated wallet

Use a separate wallet for each Yolo agent. Create a fresh setup at an explicit absolute directory if you need a separate wallet. Start it locked and unlock privately as usual. The first wallet profile has one account. Yolo Mode applies to the entire selected wallet: every active payment grant on that wallet can spend its full eligible BCH balance, including later receipts, without per-payment approval from Olivine. Revoke any clients that should not have that authority before enabling the mode. Host tool approval settings still apply.

Run `setup status --directory "$WALLET_DIR"` in the owner Terminal. Verify the wallet ID, current mode and payment policy revision. Set `REVISION` to that revision and save the new request key and complete command before sending it.

```zsh
MODE_KEY=$("$OLIVINE" request-key)
"$OLIVINE" setup set-payment-mode --directory "$WALLET_DIR" --mode yolo \
  --expected-policy-revision "$REVISION" --request-key "$MODE_KEY" \
  --acknowledge-wallet-wide-spending yes
```

Recheck status for **Yolo Mode** and the committed revision. A receipt belongs to its original request; a replay can return it after the mode has changed again. If you lose the response, repeat the same wallet, mode, expected revision and key. If a new request is refused as stale, check the current status and use a fresh key only when making a new decision.

After verifying the mode, explicitly enroll the agent's named payment grant. The `--payment-mode yolo` flag checks the wallet's current mode as part of enrollment.

```zsh
"$OLIVINE" setup connect --directory "$WALLET_DIR" --client agent --scope payments --payment-mode yolo
"$OLIVINE" setup status --directory "$WALLET_DIR" --client agent
```

After confirming the grant is active, register the command and arguments from `setup connect` in the host’s [STDIO entry](MCP.md#register-a-local-mcp-host). To retrieve the entry for an already enrolled client, use `setup launcher --format json` with the same directory and client name.

Use `setup revoke --directory "$WALLET_DIR" --client agent` to withdraw that client's grant. To return the whole wallet to **Owner Approval**, read the new revision into `REVISION` and save a fresh key for this change.

```zsh
MODE_KEY=$("$OLIVINE" request-key)
"$OLIVINE" setup set-payment-mode --directory "$WALLET_DIR" --mode owner-approval \
  --expected-policy-revision "$REVISION" --request-key "$MODE_KEY"
```

Returning to Owner Approval keeps payment grants in place and requires exact owner approval for new submissions. A mode change closes active work that has not been admitted for relay. Switching modes or revoking access cannot recall an already handed-off payment; any admitted liability remains subject to reconciliation. The authority still starts locked after a stop or restart. [Payment transitions and accounting](Payments.md#wallet-policy-and-pending-intent)

## Inspect owner status

Run status from the owner Terminal. Omit `--client` to inspect the default `mcp` client. For a named client, use the name selected at enrollment.

```zsh
"$OLIVINE" setup status --directory "$WALLET_DIR" --client payments
```

Status reports the process state and runtime version from the authenticated authority, including while locked. If the authority is offline or the version read is unavailable or unsupported, status reports the version as unknown. For a version mismatch, follow the [stop and restart steps](#stop-restart-and-reconnect) with the intended compatible executable. Different archives can share a runtime version, so stop the old authority before switching builds even when their versions match.

Unlock first to see the checked wallet and client details. Status shows the selected and scanned tips, last peer observation in Unix UTC seconds, spending readiness, any blocker, the wallet-wide mode and policy revision, and the selected client’s recorded permissions. If the running authority predates the policy read, use the orderly restart procedure with the updated executable to obtain the current revision. Historical coverage can remain readable after its observation ages out. Verify the host connection separately with `list_wallets`.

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

1. Keep any outstanding request’s original method, request key and arguments. Follow [stop and restart](#stop-restart-and-reconnect) for the same executable, wallet directory and intended peer.
2. Unlock with the existing vault passphrase in the owner Terminal and run `setup status` again. A healthy clock observation leaves synchronization and other spending checks in force. When connected to a supported peer, request fresh synchronization if status says chain evidence is unavailable.
3. Follow any recovery or client instructions in status. Once time is accepted and the client is usable, verify host access with `list_wallets`. After the read succeeds, look up or replay the outstanding request with its original method, key and arguments. An expired grant stays expired. A provably unsubmitted payment can close on restart, while admitted payment liabilities stay held.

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

Use a final checkpoint when you are ready to retire the original wallet. It preserves the complete retained address and authority history, payment liabilities and contextual headers. Plan an interruption and close your integration bridges. Stop the authority using the steps below. If an abrupt exit left stale endpoints, use the [endpoint recovery procedure](Runtime.md#explicit-stale-endpoint-recovery) before sealing.

Create a private directory outside the wallet setup. The example uses Documents for the explicitly saved encrypted artifact; choose another owner-controlled location if you do not want it included in Documents synchronization. Choose an absent output filename. Use a separate recovery passphrase of 16–1024 bytes and keep it apart from the encrypted checkpoint. The [two-phrase helper](#read-two-passphrases-in-terminal) accepts prompt labels and keeps typed input out of arguments, environment variables and terminal output.

```zsh
CHECKPOINT_DIR="$HOME/Documents/Olivine/checkpoints"
(umask 077; mkdir -p "$CHECKPOINT_DIR")
CHECKPOINT="$CHECKPOINT_DIR/wallet-final.oliv"

"$OLIVINE" setup stop --directory "$WALLET_DIR"
```

Wait for `setup status --directory "$WALLET_DIR"` to report offline. For foreground operation, also wait for `setup serve` to exit. Then seal.

```zsh
olivine_restore_input "Current vault passphrase" "Checkpoint recovery passphrase" |
  "$OLIVINE" setup seal-recovery --directory "$WALLET_DIR" --output "$CHECKPOINT"
```

Seal retires the source. Record the printed recovery point of 64 hexadecimal digits separately. Copy the encrypted checkpoint to a new filename in independent owner-controlled storage. Keep the recovery phrase separately. Compare both SHA-256 values before using the copy.

```zsh
CHECKPOINT_COPY='/absolute/path/to/independent storage/wallet-final.oliv'
/sbin/sha256sum "$CHECKPOINT" "$CHECKPOINT_COPY"
```

On Ubuntu, use `sha256sum "$CHECKPOINT" "$CHECKPOINT_COPY"` for the same comparison.

Keep the original artifact and retired source. For a restore from the verified copy, set `CHECKPOINT="$CHECKPOINT_COPY"`. The recovery point identifies the captured wallet and header state. The owner must establish whether any other copy advanced past that point.

If export was interrupted or the result was lost, keep the original directory and any output file. A retired source cannot serve again. Startup identifies the sealed source and directs you to checkpoint recovery; endpoint recovery cannot make it active again. Run `resume-sealed-recovery` with the same recovery phrase and output path to verify a matching output or complete publication. A mismatching file is preserved. You can supply a different absent output path in an existing private directory.

```zsh
olivine_passphrase "Checkpoint recovery passphrase" |
  "$OLIVINE" setup resume-sealed-recovery --directory "$WALLET_DIR" --output "$CHECKPOINT"
```

Use the owner Terminal for restore and define the two-phrase helper there. Set `CHECKPOINT` to the absolute path of the released artifact or verified copy, `RECOVERY_POINT` to the recorded digits without the final period, and `RESTORED_DIR` to a new absent path under an existing private parent. To open the restored wallet in Olivine, use the selected wallet catalog as its parent. Select the original network. Wrong phrase, network or point prevents a restore. If publication is interrupted after creation begins, preserve the checkpoint and the destination files before choosing a different absent path.

```zsh
RESTORED_DIR="$HOME/Library/Application Support/Olivine/Private/wallets/restored"
if (setopt pipefail; olivine_restore_input "Checkpoint recovery passphrase" "New wallet passphrase" |
    "$OLIVINE" setup restore-checkpoint --directory "$RESTORED_DIR" --profile mainnet \
      --package "$CHECKPOINT" --point "$RECOVERY_POINT"); then
  "$OLIVINE" setup start --directory "$RESTORED_DIR"
fi
```

The example starts offline for local inspection. In the owner Terminal, run status while locked, then unlock with the new vault phrase. Expect `Recovery: pending activation.` and check the recovery point and retained liability count.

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

## Back up and restore recovery words

New wallets use 24 English BIP39 recovery words. On macOS, choose **Management → Manage a Named Wallet…**, explicitly select the wallet and choose **Show Recovery Words**. Olivine checks the vault and locks the wallet before displaying the words. On Linux, stop the selected authority and run `setup backup-words` in your local terminal. Record the words, network and account path privately. If you selected a BIP39 seed passphrase, also back up exactly what you entered. Olivine leaves the seed passphrase undisclosed. Keep the words and seed passphrase out of chat, screenshots and session recordings. Use an encrypted recovery package for an original raw-seed wallet.

```sh
"$OLIVINE" setup backup-words --directory "$WALLET_DIR"
```

If the installation uses vault bytes you cannot enter in the owner interface, use the installation's protected unlock provider to export an [encrypted recovery package](#export-and-restore-a-restricted-recovery-package). Restore the package on your own device with a new vault passphrase you can enter in the browser or terminal. Open the restored wallet to back up its words. Keep the original installation's unlock material in its existing custody.

To recover the keys on a clean device, choose an absent setup directory and the original network. On macOS use **Restore a wallet** in the local browser, or `setup restore-words --passphrase-stdin` with a trusted FIFO writer. Linux also offers hidden terminal prompts. Supply 12, 15, 18, 21 or 24 checksum-valid English words in order and a new local vault passphrase. The default BIP39 seed passphrase is empty. The default account paths are `m/44'/145'/0'` on mainnet and `m/44'/1'/0'` on Chipnet. Receive addresses append `/0/i` to the account path, and change addresses append `/1/i`.

```sh
"$OLIVINE" setup restore-words --directory "$RESTORED_DIR" --profile mainnet
```

The restore shows the first derived receive and change addresses for comparison without allocating either address. In an independent BCH wallet, explicitly select the same account path and verify both addresses before relying on the restore. The restored store has new local identities, no grants or retained operations, and incomplete address discovery and authority history. It stays restricted. Possession of the words does not establish that another installation lost control or that its payment history is complete. Keep any earlier wallet and encrypted backups for their records.

`setup init` and `setup restore-words` each accept `--account-path` with an absolute BIP32 path such as `m/44'/145'/3'/0`. Use an apostrophe or a lowercase `h` for a hardened component. Both commands independently accept the bare `--seed-passphrase` flag. Supply the UTF-8 seed passphrase privately. Olivine applies BIP39 NFKD normalization when deriving keys. The vault passphrase separately encrypts the local wallet. A different valid seed passphrase or path can derive an entirely different account. When restoring a known wallet, use `--expected-first-receive` with its independently retained full CashAddr at receive index zero. A mismatch stops before creating the setup directory.

An owner-controlled local application can add `--passphrase-stdin` to `restore-words` for bounded input over a private FIFO. With default seed-passphrase handling, send words and a new vault passphrase in the existing [two-field restore format](LocalProtocol.md#owner-bootstrap-and-protected-unlock). With `--seed-passphrase`, send three fields in order: words, seed passphrase, vault passphrase. For `init --seed-passphrase`, send vault passphrase, seed passphrase and its exact confirmation. Prefix each field with its byte length as a little-endian `u16`, then close the FIFO after the last field. Use 16–1024 raw bytes for the vault passphrase and up to 1024 UTF-8 bytes for the seed passphrase. Never put either passphrase or the words in arguments or logs. `init` with the default seed passphrase still reads its vault passphrase as raw bytes through FIFO EOF.

### Prove that recovery words reproduce a receive address

On the issuing installation, use the unlocked original BIP39 wallet, the existing [authenticated pairing](Runtime.md#private-backup-handoff) and an already-published receive operation. Supply the original wallet and account identifiers, the current recovery generation, the receive operation identifier and its exact raw child index.

For an eligible BIP39 receive, the authenticated owner read `get_words_receive_operation` accepts the wallet and operation identifiers and supplies `recovery_words_child_index`, which Olivine checks against `--child-index`.

```sh
"$OLIVINE" setup issue-recovery-words --directory "$WALLET_DIR" \
  --pairing-directory "$PAIRING_DIR" --wallet-id "$WALLET_ID" \
  --recovery-generation "$RECOVERY_GENERATION" --account-id "$ACCOUNT_ID" \
  --operation-id "$OPERATION_ID" --child-index "$CHILD_INDEX"
```

For a socket-free installation, close the existing launcher first and supply its selected source options and [protected `--stdio-unlock-fifo`](#launch-a-socket-free-chipnet-receipt-authority). On success the issuer returns JSON with `schema_version` set to `1`, `status` set to `wordsRequestIssued`, and `invitation` and `signed_request` as hexadecimal strings. Retry with the same inputs to retrieve the original invitation and signed request. The command refuses a different receive binding in that pairing directory. Issuing the words request requires no encrypted export or recovery code.

On the owner device, use the clean words-only restore with its authority stopped. Use a protected FIFO on macOS. Linux also supports hidden terminal input. Supply the original opaque invitation independently of the signed request. Pass the `signed_request` value as returned by the issuer. It contains private receive details, so use your authenticated private channel and keep the recovery words and local passphrase out of the exchange.

```sh
"$OLIVINE" setup prove-recovery-words --directory "$RESTORED_DIR" \
  --pairing-directory "$PAIRING_DIR" --invitation "$INVITATION_HEX" \
  --signed-request "$SIGNED_REQUEST_HEX"
```

Supply the account's `--account-path` if it uses a custom path. Add `--seed-passphrase` if the account uses a BIP39 seed passphrase. On success the command returns JSON with `schema_version` set to `1`, `status` set to `wordsVerified` and a hexadecimal `proof` field. Return the proof to the issuer through the paired channel. If the proof is lost, repeat the command with the same restore, pairing and request. The issuer can recheck a retained proof without another owner prompt.

For protected input, add `--passphrase-stdin` and supply the English words followed by the restored wallet's existing local vault passphrase in the [same private pipe format used for words restore](#back-up-and-restore-recovery-words). With `--seed-passphrase`, supply the words, the BIP39 seed passphrase and the local vault passphrase in that order. Close the pipe after the last field. Keep the words and passphrases inside the owner device.

The issuing installation runs `olivine backup-handoff verify-words PAIRING_DIR`, supplying one JSON object on standard input followed by EOF. Supply `network`, `wallet_id`, `account_id`, `operation_id`, `child_index`, `address` and `proof` as strings. Use `mainnet` or `chipnet`, the original request's identifiers and canonical CashAddr, and its exact child index as a decimal string in its shortest form. On a match, verification returns `{"schema_version":1,"status":"wordsVerified"}`. A fresh process can verify the returned proof against the retained original request and the pinned owner.

The proof attests only that the local restore derives the exact requested receive address on the authenticated network and child index. It creates no grant or spending permission and leaves all funding checks in effect. The saved-file acknowledgment remains a separate check of the reopened encrypted copy.

### Reconstruct a words-only wallet from a saved paired backup

A trusted application on the owner device can use the BIP39 backup saved by `backup-handoff save` or `backup-handoff save-shared` to check that a fresh restricted wallet reproduces the original receive request. It needs the local owner pairing, the original invitation, the saved backup directory and a new wallet directory. Obtain the invitation independently of the saved files.

```sh
"$OLIVINE" setup restore-saved-words --directory "$RESTORED_DIR" \
  --pairing-directory "$PAIRING_DIR" --backup-directory "$SAVED_BACKUP_DIR" \
  --invitation "$INVITATION_HEX"
```

Supply the saved backup recovery code and a fresh local unlock passphrase, in that order, through the existing [two-field protected restore input pipe](LocalProtocol.md#owner-bootstrap-and-protected-unlock), then close the pipe. Keep both fields on the owner device. The command uses the network from the authenticated request and checks the exact saved file before creating the new store. It reconstructs and validates the saved English BIP39 words in memory. For a configured wallet it also uses the account path and derived keys from the encrypted backup. It restores a fresh restricted wallet and reopens it to verify the requested receive child. It returns only the usual `wordsVerified` proof as JSON. The issuer checks it with `backup-handoff verify-words` against its original request. The saved-file acknowledgment remains a separate operation.

This check works with the issuing installation offline. It requires no terminal and displays neither the recovery words nor an address. It proves reconstruction from the saved backup. To retain a separately usable copy of the words, choose **Management → Manage a Named Wallet… → Show Recovery Words** on macOS or use `setup backup-words` in the owner terminal on Linux. The restored wallet has no inherited grants or spending permission. Preserve any existing destination after an interrupted restore.

### Show the first funding address in the owner Terminal

Select the existing dedicated Mainnet wallet directory and its original named payment client. In the owner Terminal, run:

```sh
"$OLIVINE" setup funding-address --directory "$WALLET_DIR" --client "$CLIENT"
```

For an unlocked, separately managed authority, use the command as shown. For a socket-free installation, close the current launcher and add its existing `--stdio-unlock-fifo`. Olivine uses the original public peer saved by discovery. For an explicit native route, add the same `--peer` from the original launcher. For HTTPS payments, add the original tip, header, block and `--https-broadcast` options. Use the trusted local unlock provider to supply the FIFO input.

Olivine finds the first receive request already issued to the named client. It checks the active payment grant, payment route, current verified scan, and the owner's retained recovery evidence for that exact request. While a check is pending, the command explains the reason and withholds the address. Finish the [paired recovery check](#check-a-previously-issued-funding-address) through the trusted issuing installation before retrying. The owner Terminal command needs only the wallet directory, client name and any original source and unlock options. It never allocates a request or enrolls a grant. Independently corroborate the displayed Mainnet block before funding. [Corroborate a discovered Mainnet tip](#corroborate-a-discovered-mainnet-tip)

### Check a previously issued funding address

On the issuing installation, use `setup funding-readiness` with the existing setup directory, network, named payment client, paired directory and receive operation ID. Supply a single JSON object on standard input and close the stream. For words verification, supply `{"proof":"HEX"}` using the returned owner proof. For a previously accepted encrypted backup acknowledgment, supply `{"backup_sha256":"HEX"}` using the expected fingerprint of the recovery file. Use the established paired channel to obtain either form of evidence.

```sh
olivine setup funding-readiness --directory "$WALLET_DIR" --profile mainnet \
  --client "$CLIENT" --pairing-directory "$PAIRING_DIR" --operation-id "$OPERATION_ID" \
  < "$EVIDENCE_JSON"
```

The command reads under the selected client's existing grant. A `fundingReady` reply includes the original address and the verified local tip. A `fundingNotReady` reply includes a reason and omits the address. The route, client payment grant and spend readiness are separate fields. For a Mainnet HTTPS payment route, `relay_reachable` reports the latest process-local TLS reachability result when available. A fully synchronized empty wallet can qualify to receive while reporting `insufficientFunds` for spending. A receive-only Mainnet HTTPS route withholds the funding address.

Use the already unlocked authority, or close the original embedded session and add its existing `--stdio-unlock-fifo` and native `--peer` options. For a payment-capable Mainnet HTTPS launcher, supply its four HTTPS options with the FIFO. The embedded check uses the same wallet and waits briefly for a current observation. It starts no background payment signing or relay. Both forms check an existing request without allocating a new address or grant. Where your funding procedure calls for independent chain observation, match its selected tip against that source before relying on the result.

To make the verified owner evidence available to the normal MCP funding request, the trusted issuing installation adds `--retain-evidence yes` to the same command. Olivine verifies the active payment grant and the evidence for the original receive operation before retaining it in the wallet's protected local state. The owner reply includes `"evidence_retained": true` after the exact evidence has been saved, including on an authenticated replay of that save. This can accompany `fundingNotReady` while the peer is offline or the scan is pending. Wait for a qualified funding reply before using the address. Keep the paired installation's private directory in place. The evidence is bound to this wallet's current recovery generation and is rechecked by `request_funding_address` after a restart. Retry with the same receive request key. The MCP client supplies only the authenticated wallet and account identifiers and the request key. [First funding through MCP](MCP.md#request-a-receive-address)

### Corroborate a discovered Mainnet tip

For a dedicated Mainnet wallet enrolled with `--discover-peers`, a trusted local host can independently check the current tip over its permitted public BCH network. Take the numeric peer from the active native registration and the height and lowercase display-order block hash from the authenticated wallet's matching selected and scanned tip. The receipt monitor uses display order. The `get_sync_status` hashes are in wire order.

```sh
olivine setup corroborate-tip --directory "$WALLET_DIR" --peer "$PEER" \
  --height "$HEIGHT" --hash "$BLOCK_HASH"
```

The command first checks the supplied primary peer against the saved discovery route. It uses the existing public Mainnet DNS seeds to find candidates and excludes the primary peer's IP address. It verifies a candidate's headers from the built-in checkpoint, selects by accumulated work and requires a live terminal response for the same current tip. It reads only the saved setup and public headers. It never starts a wallet authority or changes the registered route. For an explicit-node, offline or HTTPS registration, keep that route and use a separately permitted way to check the tip.

Success exits zero and returns one JSON object with `schema_version: 1`, `status: "corroborated"`, `network: "mainnet"`, the witness `peer`, `observed_at_utc` in Unix seconds and `tip`. The tip contains integer `height`, display-order `hash` and `relative_work` as 64 lowercase hexadecimal digits measured from the built-in checkpoint. The same verified height and hash identify the same chain and its work from that checkpoint. A blocked reply exits one and omits the tip. Its `code` distinguishes unavailable discovery, a changed primary, no current witness and a current disagreement. A different IP establishes a separate endpoint. Establishing separate operators requires additional evidence. The host still checks current wallet coverage, payment route and the owner recovery proof before using an address.

## Export and restore a restricted recovery package

With the original authority running and unlocked, select a new filename in the wallet directory. Use a separate package passphrase of 16–1024 bytes. The example creates `wallet/recovery.oliv` inside the setup directory.

```zsh
olivine_passphrase "Recovery package passphrase (16–1024 bytes)" |
  "$OLIVINE" setup export-recovery --directory "$WALLET_DIR" --filename recovery.oliv
```

Keep a protected copy of the encrypted package apart from the original state and keep its passphrase separately. If the export reply is lost, check the selected file before taking further action. The export preserves the original wallet and its payment records.

For a socket-free installation, close the existing MCP launcher before exporting. Give `setup export-recovery` the same source options and protected `--stdio-unlock-fifo` as the launcher. The trusted local unlock provider supplies the original vault bytes through that FIFO. Provide the separate recovery package passphrase through protected standard input. Deliver the encrypted file through a private channel to the owner and keep its passphrase separate. [Protected unlock procedure](#launch-a-socket-free-chipnet-receipt-authority)

Use [the offline file check](Runtime.md#verify-a-recovered-receive-address) to verify the saved package and a previously issued address before restoring. Supply the public wallet, account, network, raw child index and CashAddr from the owner's private backup record. A match returns the fingerprint of the file checked.

### Save and verify a backup on macOS

Open **Olivine Backup Handoff** from a trusted local installation. Choose **Pair with Installation** and select the installation's separately authenticated public-key document. The fresh default is `~/Library/Application Support/Olivine/Private/Olivine Pairing`. To use a different parent folder on first setup, choose **Choose another folder…**, select that folder, then select the installation key. Olivine creates an **Olivine Pairing** subfolder and remembers it. Reopening or retrying reuses saved and recognized historical pairings in place.

From **Public Pairing Documents** inside **Olivine Pairing**, return `owner-public-key.txt` and `owner-code-key.txt` through the independently authenticated pairing channel. Keep the other pairing files private.

With an [authenticated setup introduction](Runtime.md#introduce-a-mac-from-an-authenticated-setup), select **All Activity** and open **Management → Review Earlier Pairing…** in Olivine. The sheet shows the request reference and both public signing keys. Select **Pair This Mac** to confirm the request. A fresh setup keeps its selection and enrollment records in `Private/Owner Handoff State` under `Olivine`. Olivine keeps existing handoff state in place and refuses to choose between two state directories. **Add Monitor** remains a separate action when the authenticated account delivery arrives. Pairing grants no spending permission.

With [sealed HTTPS monitor delivery](Runtime.md#deliver-a-monitor-and-its-recovery-proof) configured for the pairing, open All Activity and choose **Management → Review Earlier Pairing…**. Select **Add Monitor** when the installation appears. In **Recovery**, choose **Use Delivered Backup…**, set and confirm a local recovery vault passphrase, and select **Verify Delivered Backup**. Olivine opens the encrypted backup locally, verifies the original receive address, and sends the signed proof to the paired installation. Interrupted delivery resumes from the private outbox.

For an independent copy, choose **Export Owner Backup…**, give the encrypted package and its recovery code separate private folders, and unlock the local recovery vault. Keep both copies available if you lose the installation or this Mac. The encrypted package and separate code work with the [restricted restore](#rehearse-a-restore) procedure.

If the installation sends a public recovery-code check, choose **Confirm Recovery Code Path**. Select the signed offer and an existing owner-private folder for the result. Return only `code-check-confirmation.txt`. The check can run before transferring any wallet files. [Installation-side commands](Runtime.md#private-backup-handoff)

For an encrypted code check, a trusted local delivery client can invoke the companion executable:

```sh
olivine-backup-handoff confirm-code-check-sealed \
  --runner-code-key "$INSTALLATION_CODE_CARD" \
  --offer "$RECEIVED_ENCRYPTED_OFFER" \
  --output-directory "$PRIVATE_OUTBOX"
```

Use absolute paths and an existing owner-private outbox. The command uses the recorded owner pairing location and leaves `code-check-confirmation.oliv` for the delivery client. It exits with status 3 when there is no saved pairing. A new owner authenticates the installation's public-key document through the first-time pairing action. The installation separately authenticates the owner's public key. [Installation-side commands](Runtime.md#private-backup-handoff)

When the trusted setup integration has configured HTTPS delivery, it can run `olivine-backup-handoff confirm-code-check-https`. The companion uses the saved pairing directory, its configured service location and its scoped CA. It fetches and verifies the sealed offer and returns the sealed confirmation. [Delivery setup](Runtime.md#deliver-the-sealed-code-check-over-https)

Choose **Save Backup** and select the public invitation, the downloaded signed request and the downloaded encrypted file. Choose separate locations for **Olivine Backup** and **Olivine Recovery Code**. The app verifies the files and saves the encrypted backup and its recovery code in separate owner-private folders. Keep the code apart from the backup and retain it for a future restore. The invitation contains only the public request reference. Use a private delivery channel for the signed request and encrypted backup.

Close the action after saving. Open the app again and choose **Verify Saved Backup**. Select the same invitation, choose the saved backup folder, then select `recovery-code.txt` from **Olivine Recovery Code**. The app verifies the reopened backup and records `acknowledgment.txt` on success. Send only that acknowledgment back to the originating installation. If you already had a pairing in a different location and Olivine asks for it, select that existing folder. [Installation-side commands](Runtime.md#private-backup-handoff)

The macOS bundle uses Apple's built-in Automator picker actions and property-list reader. Olivine handles backup reads, file writes, validation and signing in Rust. Build the executable and bundle its metadata and declarative workflow resources:

```sh
cargo build --locked --offline --release --bin olivine-backup-handoff
app="Olivine Backup Handoff.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
install -m 0755 target/release/olivine-backup-handoff "$app/Contents/MacOS/olivine-backup-handoff"
install -m 0644 Packaging/macOS/BackupHandoff-Info.plist "$app/Contents/Info.plist"
cp -R Packaging/macOS/BackupHandoff-Workflows "$app/Contents/Resources/"
```

For distribution, sign and notarize the resulting application through the ordinary macOS distribution process. The owner opens the graphical bundle in Finder without running these build steps.

### Rehearse a restore

Select the network in the backup and a new, absent destination under an existing owner-controlled parent. On macOS, supply the backup recovery code and new vault passphrase through a protected two-field FIFO. Linux also offers hidden prompts. Keep both phrases out of the command and its arguments.

```sh
RECOVERY_PACKAGE='/absolute/path/to/saved recovery.oliv'
RESTORED_DIR='/absolute/path/to/new Olivine wallet'
"$OLIVINE" setup restore --directory "$RESTORED_DIR" --profile mainnet \
  --recovery-package "$RECOVERY_PACKAGE"
```

The restored wallet starts locked and restricted. It preserves the original keys, wallet identity, known address ranges and payment policy. It gets a new recovery generation and owner bootstrap. The package lacks grants, retained requests, payment liabilities and accounting history. Restoration creates no fresh proof. Preserve the original wallet for its payment and authorization history.

For local inspection, choose **Management → Manage a Named Wallet… → Check Wallet Status** if the restored wallet is in the app's catalog. For a custom directory, start its Unix-socket authority with `setup start --directory "$RESTORED_DIR"`, supply the new vault passphrase through protected FIFO to `setup authorize --directory "$RESTORED_DIR" --passphrase-stdin` and run `setup status --directory "$RESTORED_DIR"`. A trusted application can also inspect a long path through the socket-free `setup status` options `--directory`, `--client`, `--peer` and `--stdio-unlock-fifo`. The restricted copy stays unavailable for client enrollment and ordinary spending. After an interrupted restore, retain the package and any files at the destination. [Recovery limits](Wallet.md#supported-state-and-recovery-limits)

Trusted local hosts can still supply two length-prefixed raw phrases through the protected restore input pipe. Use this interface for a backup code containing bytes that cannot be entered on one terminal line.

### Read the balance of a restricted restore

After restoring a BIP39 wallet from words or an encrypted recovery package, start it with its intended chain source and unlock it. Olivine first checks the saved ranges and nearby confirmed address history. For a supported account it then checks raw receive and change indices 0 through 65,535, which can find payments to addresses beyond the first pass. Use `setup status` to see the subtotal and the ranges that produced it. During the wider block scan the subtotal is pending. Spending stays restricted because the restore has incomplete authority history. [Coverage and limits](ReadsAndSync.md#amounts-and-pages)

The authenticated [owner `get_balance` command](Runtime.md#executable-grammar) reports the same scoped result. A restore with incomplete authority history leaves the full balance unavailable. `recovery_scan` includes the first block and the exclusive receive and change child bounds starting from index zero. Once `view.scan_complete` is true, `recovery_scan.confirmed_in_range_sat` gives the remaining confirmed value for those watches at `view.scan_tip`. Addresses beyond either bound can have activity outside that scan. [Coverage and amount fields](ReadsAndSync.md#amounts-and-pages)

### Move recovered Mainnet BCH to a new wallet

On macOS, open **Management → Recover Wallet Funds…** after restoring a restricted wallet from words or a saved backup. Unlock the named restore and use its saved BCH peer or enter a trusted numeric peer. Check the verified chain and any saved operations. Create a new owner wallet in the sheet, record its recovery words privately and verify the requested words from your copy. For a later sweep, open the same reserved owner wallet.

Prepare a sweep and review its destination, amount, miner fee, total debit and scan coverage before choosing **Approve This Sweep**. If the app closed during approval, unlock the same restore and check its saved operations. An uncertain sweep can only retry its retained signed transaction. After a confirmed conflicting payment, prepare and separately approve a new sweep for the remaining eligible funds.

After losing an installation, use a confirmed recovery sweep to move the available BCH to a separate wallet you control. Stop the restored wallet's local authority. Choose a new owner-private directory on local storage and supply a trusted native BCH peer as a numeric IP address and port. On macOS, add `--passphrase-stdin` and use the protected FIFO described below. Linux also offers hidden prompts. The command creates an independent 24-word BIP39 wallet if the destination is new. Keep its keys off the lost runner.

```sh
"$OLIVINE" setup recovery-sweep --directory "$RESTORED_DIR" --peer "$BCH_PEER" \
  --destination "$NEW_OWNER_DIR"
```

The sweep checks the verified selected chain from the saved scan start and reports the covered receive and change ranges. It offers one transaction for the confirmed, mature plain BCH it finds within that coverage. Immature funds and token outputs are excluded. If the available outputs require more than 100 inputs, the command withholds a quote. A long scan can take multiple runs. Repeat the command to resume saved progress.

Back up the destination's recovery words with **Management → Manage a Named Wallet… → Show Recovery Words** on macOS or with `setup backup-words --directory "$NEW_OWNER_DIR"` on Linux. Verify the destination before approving. Review the exact CashAddr, amount, miner fee and total debit. Copy the quote digest into `--approve` within five minutes. An expired unsigned quote can be replaced by running the preparation command again.

```sh
"$OLIVINE" setup recovery-sweep --directory "$RESTORED_DIR" --peer "$BCH_PEER" \
  --approve "$QUOTE_DIGEST"
"$OLIVINE" setup recovery-sweep --directory "$RESTORED_DIR" --peer "$BCH_PEER" \
  --operation-id "$SWEEP_OPERATION_ID"
```

Keep the restored wallet files and the operation ID. Check its status if an approval reply was interrupted. Any repeat of that approval can relay only the original signed transaction, with at most three attempts. The wallet retains up to eight signed sweeps and withholds new quotes when its retained history is full. If another payment confirms first, review a new quote for the remaining eligible BCH.

Only the funds moved by the confirmed sweep are protected by the new wallet's keys. A reorganization can remove that confirmation. Send future deposits to the new wallet. The original keys can still spend deposits sent to any old address. If this happens, use the same owner wallet when preparing another sweep. The restored source remains restricted for ordinary payments and client enrollment. Its retained sweep history is part of its encrypted live wallet state. Keep those files to reconcile an interrupted transfer.

A trusted owner-local application can use `--passphrase-stdin --format json`. Preparation reads the restored and destination passphrases as two protected restore-input fields in that order. Approval and status read the restored passphrase as single protected FIFO input. The sweep is a local owner command.

## Disconnect, update and remove

### Stop the current installation

Disable the client entry in the MCP host and close its bridge. If you want to withdraw the grant, use `setup revoke --directory "$WALLET_DIR"` while unlocked. Include `--client NAME` for a named client. For an update that keeps access, keep the existing client name and grant.

```zsh
"$OLIVINE" setup stop --directory "$WALLET_DIR"
```

Wait for `setup status --directory "$WALLET_DIR"` to report offline before restarting. For foreground operation also wait for `setup serve` to exit. [Stop and recover endpoints](#stop-restart-and-reconnect)

### Update the executable

1. In a separate Terminal, verify the new archive using its separately supplied digest, read its compatibility notes and extract into a new installation directory. Keep the old owner Terminal pointed to the old executable while its authority is running. [Installation and verification](#install-alongside-your-data)
2. Stop the old bridge and authority from the old installation. After the authority exits, use the verified new executable to [restart the same wallet](#stop-restart-and-reconnect). Keep the existing `WALLET_DIR`, network, intended peer and client name. Check that it starts locked and unlock using its existing vault passphrase.
3. Run `setup launcher --client NAME --format json` from the new executable with the existing wallet directory. Use `mcp` for the default client. Replace the host entry's command and arguments with the returned ones. The entry uses the new executable with the existing wallet and grant.
4. Run `setup status` to check the running authority’s version. Start a new bridge through the host and check the version in its initialize response when the host exposes it. If the host still uses its previous launch configuration, open a fresh session with the verified entry. Verify `list_wallets` and `list_accounts` before a retained request lookup or exact replay. Keep the earlier executable until those checks pass. [Identify the responding bridge](MCP.md#identify-the-responding-bridge)

An older executable can reopen the wallet only when it supports the stored wallet and header formats and the selected chain rules. Use a Faster Blocks-capable executable for a Chipnet wallet or header store that has advanced into the new interval. Executables that predate final checkpoints cannot open checkpoint-restored wallets. A retired source cannot serve. If the new executable refuses startup, keep the original wallet directory and check the diagnostic and recovery instructions before trying another version or creating state. The Chipnet profile activates Faster Blocks at parent 11-header median time `1794744000` on each branch and refuses candidates whose parent's median reaches `1826280000`. Compare the network and boundary before synchronizing. [Supported intervals](ChainProfile.md#bounded-rule-interval)

### Remove an installation

Disable any host entry that still points to the installation and stop its processes. In Finder, choose Go to Folder and enter the exact `INSTALL_DIR` used for that extraction. Check that it contains the executable and `BUILD-INFO.txt` for the build being removed. Move only that installation directory to Trash. Keep `WALLET_DIR`, its wallet, headers, owner bootstrap and client records, and separately stored recovery artifacts. Removing the installation leaves wallet data and recorded payment liabilities intact. [Payment lifecycle](Payments.md)
