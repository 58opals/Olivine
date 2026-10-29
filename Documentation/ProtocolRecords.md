# Version-1 protocol records and projections

Status: specified, not implemented. [LocalProtocol](LocalProtocol.md) owns transport, authentication, method parameters, canonical request payloads and state transitions. This document fixes their stored records and public result fields. [WalletFormat](WalletFormat.md) owns the enclosing encrypted snapshot. No permissive JSON maps or implementation-selected fields are implied by the tables below.

## Encoding and root mapping

All object fields below are emitted in the listed order without insignificant whitespace. Every listed field is required; an optional value is encoded as JSON `null`, not omitted. A tagged union has exactly the fields of its selected variant. Unknown and duplicate fields, duplicate identities, broken references, invalid enum values, inconsistent counters and mismatched cross-record gates are rejected. Rejecting malformed state never means silently dropping a record.

Stored unsigned integers are canonical decimal strings with their named `u16`, `u32` or `u64` range, except the network enum is JSON integer `1` or `2` and the root schema is JSON integer `1`. Booleans are JSON booleans. IDs are 16 decoded bytes/32 lowercase hexadecimal characters; request keys are 32 bytes/64 lowercase hexadecimal characters; digests are 32 bytes/64 lowercase hexadecimal characters. `Hex` is even-length lowercase hexadecimal without a prefix. A `ChainPoint` has ordered fields `height:u32`, `hash:Digest`, with the hash in internal/wire order. An `Outpoint` has `txid:Digest` in internal/wire order and `index:u32`. Public displayed transaction IDs explicitly reverse the internal hash bytes. A `CapabilityMask` is a `u32` with no bits outside `63`.

The snapshot root `schema_version` JSON integer `1` encodes exactly logical-state version `1` and local-protocol version `1`. No independent root fields with those two names are serialized. The authenticated envelope's plaintext schema must also be `1`.

The following required WalletFormat `wallet` fields have these types and invariants. WalletFormat alone owns their root/object field order; this table does not append fields or define a second order:

| Field | Type / initial value / invariant |
| --- | --- |
| `policy_revision` | `u64`, initially `1`; increments on a policy change, never wraps |
| `last_effect_utc` | `u64`, greatest UTC second admitted at an authoritative effect barrier; never decreases |
| `account_restriction_revision` | `u64`, initially `0`; increments for material gate/liability/support changes, not routine observation timestamps |
| `spending_gate` | `SpendingGate` below, for the single declared account |
| `authority_history_complete` | Boolean, true for a new intact store; incomplete recognized restoration cannot set it true without the documented complete-history recovery evidence |

`owner_reference` has exactly `credential_id:ID` equal to the all-zero owner principal, `generation:u64` equal to `1`, and `key_commitment:Digest`. The commitment is `SHA256(ASCII("olivine/owner-bootstrap/v1") || 0x00 || bootstrap_key:32)`. Compare it with the loaded external key after successful snapshot decryption and before admitting unlocked authority. A mismatch stays locked/restricted. This detects an accidental replacement; it is not an independent nonrollback anchor.

The wire parser's 262144-byte/16384-value/1024-array-element limits apply to local and MCP messages. Persisted snapshots instead have the WalletFormat 67108864-byte plaintext bound, depth 32, object size 128 fields, and at most 65536 entries in any root or record array. Reuse the same parser/serializer with these two fixed context limits. String/key/number grammar stays the same; signed transaction `Hex` is at most 28356 characters for the selected maximum-100-input, two-output P2PKH profile. Reaching a resource bound rejects new dependent effects before publication; it never deletes lifetime request bindings or unresolved evidence to make room. An explicit format/storage evolution is needed before additional work that cannot fit.

## Durable records

Each integration has exactly one grant in this profile, and `grant_id` is an alias of its identical `integration_id`, not another independently generated identity. New enrollment chooses a new alias; rotation preserves it. All cross-record references enforce this equality. Array ordering is by decoded record ID unless another order is specified. All records belong to the snapshot wallet/network; stored references must agree with that enclosing identity.

| Record | Exact ordered fields |
| --- | --- |
| `Integration` in root `integrations` | `integration_id:ID`, `credential_generation:u64`, `mac_key:Digest-or-null`, `status:active-or-retired`, `recovery_generation:ID` |
| `Grant` in root `grants` | `grant_id:ID`, `integration_id:ID`, `account_id:ID`, `network:u32`, `capabilities:CapabilityMask`, `expires_at:u64-or-null`, `expired:Boolean`, `revoked:Boolean`, `revision:u64`, `policy_revision_at_issue:u64`, `recovery_generation:ID` |
| `RequestBinding` in root `request_bindings` | `principal_id:ID`, `effect_tag:u16`, `request_key:RequestKey`, `request_format:u16` equal to `1`, `canonical_payload_hex:Hex`, `payload_digest:Digest`, `result:BindingResult` |
| `SpendingGate` in `wallet.spending_gate` | `unsubmitted_operation_id:ID-or-null`, `liability_operation_ids:ID-array` sorted uniquely |
| `Operation` in root `operations` | `operation_id:ID`, `kind:receive-or-synchronize-or-payment`, `origin_principal_id:ID`, `origin_grant_id:ID-or-null`, `origin_credential_generation:u64`, `origin_recovery_generation:ID`, `account_id:ID`, `request_binding_digest:Digest`, `detail:OperationDetail` |

Active integrations have a usable 32-byte encrypted MAC key and a current generation; retired integrations have `mac_key:null`. Rotation replaces the current key and increments the generation atomically, without changing integration/grant IDs or old request bindings. Revocation/observed expiry retires the credential, invalidates sessions and affected unsubmitted work, and preserves original operation/grant history. Revoked or expired grants cannot be revived by rotation. Grant `revision` starts at `1` and changes for revocation/recorded expiry; `policy_revision_at_issue` is provenance, not permission to ignore the current wallet policy.

`payload_digest` is the complete request-binding digest defined in LocalProtocol, including its namespace and canonical payload; it is not merely a hash of caller JSON. A request record is immutable except for the retained target's separately stored current state. Its result cannot change into another effect. `BindingResult` is one of these exact variants:

| `kind` | Other ordered fields / meaning |
| --- | --- |
| `operation` | `operation_id:ID`; lookup/replay projects that same operation's current state |
| `credentialIssued` | `integration_id:ID`, `grant_id:ID`, `credential_generation:u64`, `delivery_consumed:Boolean` equal to true; no MAC key is retained in the receipt |
| `acknowledged` | `target_id:ID-or-null`, `resulting_revision:u64-or-null`; a retained non-payment owner transition |
| `ownerRelay` | `operation_id:ID`, `attempt_id:ID`; one consumed owner command, never another permit |
| `refused` | `code:PublicErrorCode`; retained definitive no-effect result |

Enrollment/rotation publishes `credentialIssued` with delivery consumed before first secret delivery. Only the first admitted owner response may include the fresh integration key. Response loss or same-key replay returns the receipt without its key; a new rotation is needed. Temporary pre-admission blockers need not create a binding/consumption receipt; retrying their same key must still satisfy the unchanged normalized context. Never acknowledge a reusable unconsumed relay permit.

`OperationDetail` has one of these closed shapes:

| Operation kind | Exact ordered detail fields |
| --- | --- |
| `receive` | `state` equal to `published`, `allocation_id:ID`, `published_at_utc:u64` |
| `synchronize` | `state:queued-or-running-or-completed-or-failed`, `requested_from:ChainPoint-or-null`, `target_tip:ChainPoint-or-null`, `completed_tip:ChainPoint-or-null`, `blocker:BlockerCode-or-null` |
| `payment` | `state:PaymentState`, `closure_reason:ClosureReason-or-null`, `preview:Preview-or-null`, `preview_digest:Digest-or-null`, `preparation_created_at_utc:u64`, `preparation_expires_at_utc:u64`, `policy_revision:u64`, `submission_requested:Boolean`, `approval:Approval-or-null`, `signed_transaction_hex:Hex-or-null`, `signed_transaction_digest:Digest-or-null`, `txid:Digest-or-null` in internal order, `ordinary_admissions:u32`, `owner_admissions:u32`, `next_ordinary_relay_at_utc:u64-or-null`, `ordinary_eligibility_retired:Boolean`, `attempts:Attempt-array`, `resolution_history:Resolution-array`, `liability_held:Boolean`, `blocker:BlockerCode-or-null` |

The published receive allocation and request binding are committed with the frontier before address disclosure. A lost response never makes that index fresh again. Synchronization requests are retained effects but hold no spending gate. Payment `Preview` is null only during `preparing` or a failure before a complete plan existed; its request binding still retains the exact normalized intention. Signed bytes, digest and txid become present together before first relay admission and never change afterward. `signed_transaction_digest` is single SHA-256 over the complete signed bytes; `txid` is their double-SHA-256 hash. `ordinary_admissions` is `0..3`; the ordinary counter and owner counter equal their respective retained attempt counts. No restore, chain undo or rotation reduces them.

`PaymentState` is exactly `preparing`, `prepared`, `pendingApproval`, `ready`, `submitting`, `uncertain`, `confirmed`, `conflicted`, or `closedUnsubmitted`. `ClosureReason` is exactly `cancelled`, `rejected`, `expired`, `authorizationInvalidated`, `restartInvalidated`, or `failedUnsubmitted`. A non-null closure reason is required only for `closedUnsubmitted`. `ordinary_eligibility_retired` becomes permanently true after any confirmed/conflicted resolution; invalidating that resolution cannot clear it. Preparation/approval expiration closes only provably unsubmitted states, never a submitting/uncertain liability.

The spending gate's unsubmitted ID references at most one preparing/prepared/pending/ready operation. First durable admission atomically replaces that unsubmitted hold with its liability reference. `liability_operation_ids` contains exactly the operations with `liability_held:true`; there can be several after older evidence is invalidated. New preparation is prohibited while either part of this gate is nonempty. Reorganisation restores an old liability without overwriting newer ones, invalidates affected unsubmitted plans, and changes the material restriction revision. A live transport slot is process-local and is never mistaken for a durable liability or recreated as an active network call after restart.

### Immutable preview and approval

The `Preview` object has these exact ordered fields:

| Field | Type |
| --- | --- |
| `wallet_id`, `account_id`, `operation_id` | IDs, in that order |
| `network` | `u32` |
| `origin_principal_id`, `origin_credential_generation`, `recovery_generation` | ID, `u64`, ID |
| `recipient` | Canonical lowercase explicit-prefix CashAddr |
| `recipient_script_hex` | Exactly 25 P2PKH script bytes |
| `amount_sat` | `u64` |
| `inputs` | Ordered array, 1..100, of `SelectedInput` |
| `change` | `Change` or null |
| `fee_sat`, `serialized_size`, `target_fee_rate_sat_per_byte` | `u64`, `u32`, `u64` equal to `1` |
| `created_at_utc`, `expires_at_utc`, `policy_revision` | Three `u64` values |

`SelectedInput` has ordered fields `outpoint:Outpoint`, `amount_sat:u64`, `script_hex:Hex` of exactly 25 bytes, `chain:receive-or-change`, `child_index:u32`, `creation_point:ChainPoint`, `coinbase:Boolean`. Preserve the actual selection order fixed by AgentRuntime. `Change` has `allocation_id:ID`, `child_index:u32`, `public_key:Hex` of exactly 33 bytes, `script_hex:Hex` of exactly 25 bytes, `amount_sat:u64`. Values and scripts must match the wallet's derived account and current eligible outpoints. The preview's actual fee includes any selected sub-dust-change remainder and may exceed its one-satoshi/byte target rate as specified in AgentRuntime; it is not silently described as an exact fee cap.

`preview_digest = SHA256(ASCII("OLIVINE-PREVIEW-V1") || 0x00 || canonical_preview_JSON_bytes)`. The preview JSON uses the exact fixed record field order above, compact formatting, explicit nulls and canonical ASCII value grammars; no arbitrary Unicode/user-label field is included. It excludes the digest itself. Canonical CashAddr/scripts, exact selected input order, fee/change, deadlines, origin and policy context are therefore covered without a general JSON-canonicalization framework.

`Approval` has ordered fields `owner_request_binding_digest:Digest`, `preview_digest:Digest`, `policy_revision:u64`, `recovery_generation:ID`, `origin_principal_id:ID`, `origin_credential_generation:u64`, `approved_at_utc:u64`, `status:active-or-invalidated`. It covers only that immutable payment's ordinary same-byte allowance under current authority, not a new operation or an extra owner relay. Credential/policy/generation invalidation cannot be reversed merely by replaying the old approval command. Historical command bindings remain retained even when the current approval is invalidated or replaced.

### Relay attempts and resolution evidence

`Attempt` has ordered fields `attempt_id:ID`, `number:u32` starting at one across both kinds, `kind:ordinary-or-owner`, `owner_request_binding_digest:Digest-or-null`, `signed_transaction_digest:Digest`, `admitted_at_utc:u64`, `authority:AttemptAuthority`, `phase:admitted-or-handedOff-or-ended`, `transport_outcome:pending-or-noHandoffProven-or-localWriteComplete-or-transportError-or-unknown`. Preserve the order of admissions. An owner attempt requires its consumed command digest; an ordinary attempt requires null. `AttemptAuthority` has `principal_id:ID`, `credential_generation:u64`, `grant_id:ID-or-null`, `policy_revision:u64`, `recovery_generation:ID`, `approval_binding_digest:Digest-or-null`. Owner attempts use the reserved owner principal and no grant. Ordinary attempts use the originating integration's still-current grant/generation. A possibly transmitted attempt never becomes no-handoff solely from a timeout, restart or missing observation.

Admission numbering, ordinary/owner counters, immutable bytes, request receipt, `submitting` state and liability gate are published together. `admitted` is conservatively possibly sent after a crash. `localWriteComplete` is not an acceptance claim. The final current-authority check and synchronous transport handoff remain ordered as LocalProtocol requires; no network await is placed inside that final ordering step. Lower transports do not initiate an additional relay without a new admitted attempt.

`Resolution` has ordered fields `kind:confirmed-or-conflicted`, `supporting_point:ChainPoint`, `transaction_id:Digest` in internal order, `conflicting_input:Outpoint-or-null`, `account_scan_tip:ChainPoint`, `observed_at_utc:u64`, `valid:Boolean`, `invalidated_at_view:ChainPoint-or-null`. A confirmed resolution references the exact retained transaction and has no conflicting input. A conflict resolution references an independently parsed confirmed transaction spending at least one retained input. In both cases fresh coherent accounting of every original input and change is required before release. Persist the positively verified source/view facts; a peer's hash assertion or missing input is not such evidence. Keep invalidated resolution records as history. Chain undo can invalidate support and reopen the original liability but cannot delete its earlier admission or authorize a replacement payment.

## Public projections and results

Public projection unsigned values use the same canonical decimal-string grammar unless explicitly marked as the network/protocol JSON-integer enum. Public results use a closed `{ok:true,data:...}` or `{ok:false,error:...}` envelope. An error has exact ordered fields `code:PublicErrorCode`, `message:UTF8-string` of at most 256 bytes, and `operation_id:ID-or-null`; it contains no raw exception/request/secret. `PublicErrorCode` is the closed LocalProtocol error set. `BlockerCode` is that set plus `approvalNeeded`, `pendingReconciliation`, and `relayBudgetExhausted`; these additional values report a retained operation/view condition rather than a failed payment intention. `pendingApproval`, `submitting`, `uncertain`, and exhausted ordinary relay are retained operation outcomes, not an error claiming non-submission. Only the owner credential-delivery result may contain a new integration key.

`View` has `selected_tip:ChainPoint-or-null`, `scan_tip:ChainPoint-or-null`, `observed_at_utc:u64-or-null`, `scan_complete:Boolean`, `spend_ready:Boolean`, `blocker:BlockerCode-or-null`. A selected/scan tip does not independently prove peer/network freshness. Wallet/account projections have `wallet_id:ID`, `account_id:ID-or-null`, `network:u32`, `policy:autonomous-or-approvalRequired`, and `view:View`; null account is used only for wallet listing. Permission to see the account does not confer another integration's operations.

| Agent result | Exact `data` fields |
| --- | --- |
| `list_wallets` | `wallets`: array of authorized wallet projections |
| `list_accounts` | `accounts`: array of authorized account projections |
| `get_balance` | `wallet_id`, `account_id`, `network`, `view`, `confirmed_sat`, `immature_sat`, `reserved_sat`, `spendable_sat`, `unsupported_token_sat`, `unsupported_token_output_count`; amount values are `u64`, the count is `u32`, and unavailable values are null |
| `list_transactions` | `wallet_id`, `account_id`, `network`, `view`, `transactions`, `next_cursor`; each transaction has `txid` in displayed order, `chain_point`, `confirmations:u32`, `incoming_sat:u64`, `outgoing_sat:u64`, `fee_sat:u64-or-null` |
| `list_utxos` | `wallet_id`, `account_id`, `network`, `view`, `utxos`, `next_cursor`; each UTXO has `outpoint`, `amount_sat:u64`, `script_hex`, `creation_point`, `confirmations:u32`, `coinbase:Boolean`, `mature:Boolean`, `reserved:Boolean`; outpoint txid uses the documented internal order |
| `get_sync_status` | `wallet_id`, `account_id`, `network`, `view` |
| Any retained operation result | `operation`: the applicable operation projection below |

Unknown/not-yet-scanned amounts/counts are null with an availability blocker, never fabricated zero. `confirmed_sat` includes all confirmed owned native satoshis, including native value in token-bearing outputs and immature coinbase outputs. `unsupported_token_sat` and `unsupported_token_output_count` explicitly report the token-bearing subset; they do not make the whole wallet unavailable. Immature, reserved and unsupported values are descriptive subsets and must not be added as disjoint balances. Spendable value includes only mature, confirmed, unreserved plain-BCH outputs and is zero while the account gate is held; known positive funds remain visible. Transaction history lists the scanned selected-chain view; not-yet-confirmed outgoing intent remains visible as its payment operation. `list_utxos` is explicitly a plain-BCH-only projection. The underlying durable `utxos` records also retain owned token-bearing outpoints/native amounts and exact serialized script bytes with `asset_kind:tokenBearing`; such records are never reserved or selected. Balance subset/count fields keep them visible without implementing token spending or token-unit accounting.

The public preview contains the Preview fields in their declared order, except each input omits `chain` and `child_index`, and change contains only `script_hex` and `amount_sat`; no private derivation path or public-key descriptor is projected. Its separate preview digest still binds the complete authority-owned immutable record. A payment projection has `operation_id`, `kind` equal to `payment`, `account_id`, `network`, `request_key`, `state`, `closure_reason`, `preview`, `preview_digest`, displayed `txid` or null, `ordinary_admissions`, `owner_admissions`, `next_ordinary_relay_at_utc`, `liability_held`, and `blocker`. It contains no private path/descriptor, MAC key, seed or arbitrary signing object; signed bytes stay in the authority. A receive projection has `operation_id`, `kind` equal to `receive`, `account_id`, `network`, `request_key`, `state` equal to `published`, `address`, `script_hex`, and `allocation_id`. A synchronization projection has `operation_id`, `kind` equal to `synchronize`, `account_id`, `network`, `request_key`, `state`, `requested_from`, `target_tip`, `completed_tip`, and `blocker`. Retained lookup/replay yields that current projection after current disclosure checks, not another effect.

Transactions are ordered by descending confirmation height, then ascending internal transaction-ID bytes. UTXOs are ordered by ascending internal transaction-ID bytes, then output index. Page size is 40. Cursor bytes are exactly `wallet_id:16 || account_id:16 || collection:u8 || view_revision:u64LE || next_offset:u32LE`, encoded as 90 lowercase hexadecimal characters; collection `1` means transactions and `2` means UTXOs. `view_revision` is the committed source snapshot sequence for that public view. Reject mismatching scope/collection, out-of-range offset or changed view with `staleCursor`; no historical snapshot is retained solely for a cursor. `next_cursor` is null at the end. A cursor is not an authorization token; constructing or altering one never expands scope.

Owner `list_integrations` returns `integrations`, each with `integration_id`, `grant_id`, `credential_generation`, `account_id`, `network`, `capabilities` as its unique named set, `expires_at`, `expired`, and `revoked`; no MAC key or stored verifier is exposed. Owner enrollment/rotation first delivery adds `credential_key` to the typed credential-issuance result once; subsequent replay includes `credential_delivery` equal to `consumed` and no key. Policy/revocation/approval/rejection/enable acknowledgments return the retained typed acknowledgment/updated operation as applicable. Additional owner relay returns the same operation plus consumed `attempt_id`, never an unconsumed permission.

`get_owner_status` and `get_recovery_status` use the exact LocalProtocol process/recovery fields; recovery status additionally identifies `authority_history_complete`, `discovery_complete`, `recovery_generation`, `liability_operation_ids`, and `blocker`. It does not expose secret recovery contents. Only positively established complete coverage permits enablement; an owner assertion, expired timeout, finite empty scan gap or missing transaction cannot fabricate coverage.

## Record acceptance requirements

Golden tests must exercise every frozen effect tag and record variant, not derive expected canonical payloads from the encoder under test. Cross-record checks include record/header network/identity agreement; one integration/grant pairing; generation eligibility; payload digest/reference equality; one request identity per effect; exact owner receipt-to-attempt consumption; counter/attempt equality; live gate/liability membership; immutable bytes/txid/preview binding; and preserved restrictions after invalidated confirmation/conflict support. Confirm that reorganisation undo cannot restore old credentials, lower a frontier/high-water/counter, free a request key, or recreate a payment. These requirements are a vector inventory, not an executed qualification claim.
