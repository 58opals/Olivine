# Wallet custody and snapshot format

Status: specified, not implemented. The existing executable remains a headers client. This document defines the first independent agent wallet's cryptographic profile, encrypted snapshot and recovery-package contracts. It does not establish cryptographic qualification or support for live custody.

## Cryptographic and account profile

All implementation code is Olivine-owned pure Rust, without third-party normal, development, build or target-specific code dependencies. Rust's standard library and supported OS services remain the platform foundation. The [cryptographic reference inventory](References/cryptography.json) pins actual source bytes for specifications, constants and independent vectors; those sources are not runtime or build dependencies.

The wallet seed is exactly 32 uniformly random bytes obtained from the qualified OS entropy source. It is a BIP32 seed, not a BIP39 entropy/mnemonic representation. Apply BIP32 master and child derivation without a bespoke modification. An invalid master seed is rejected before wallet creation completes; invalid child candidates follow BIP32's skip-to-next-index rule. Persist the actual selected child and next candidate index before revealing an address or admitting a payment using change.

| Network tag | Account path | Receive chain | Change chain | Address prefix |
| --- | --- | --- | --- | --- |
| `1`, BCH mainnet | `m/44'/145'/0'` | `/0/i` | `/1/i` | `bitcoincash` |
| `2`, BCH chipnet | `m/44'/1'/0'` | `/0/i` | `/1/i` | `bchtest` |

These are distinct wallet/network identities. The test-network derivation does not authorize seed reuse with mainnet. Account index is fixed at zero. Address indices are non-hardened candidates `0..2^31-1`; `2^31` is the exhausted frontier sentinel and is never derived. The receive/change frontiers are exclusive next-candidate indices, including any invalid candidates skipped by BIP32. The first profile does not import/export legacy extended-key strings or provide a general derivation API. Published BIP32 vectors may be independently normalized to raw fixtures without adding such a production API.

The durable birthday is exactly the selected network profile's fixed trusted checkpoint height **and hash** in [ChainProfile](ChainProfile.md); scanning includes that block. Validate this binding on creation, open and recovery. New wallets do not adopt the current tip as their birthday. Supported reorganizations descend from the fixed checkpoint, leaving this birthday anchor stable; a fork at or below it is unsupported. A recovery package retains its original profile/birthday. A future reviewed profile migration must preserve the original birthday and required coverage, never move it forward to avoid scanning or reinterpret it under a different network.

Use compressed secp256k1 public keys and `RIPEMD160(SHA256(compressed_public_key))` for plain non-token P2PKH addresses/scripts. Emit lowercase CashAddr with its explicit network prefix. Accept the selected network only, reject mixed case and malformed padding/checksum/version/length, and normalize an otherwise valid all-uppercase address to lowercase. The initial payment destination profile accepts only explicit-prefix, plain 160-bit P2PKH addresses; token-aware and other script/address types are reported unsupported rather than reinterpreted.

The sole initial signature algorithm is BCH Schnorr. The challenge is SHA-256 over `r[32] || compressed_public_key[33] || message_digest[32]`, reduced modulo the secp256k1 order; use BCH's quadratic-residue rule for the nonce point. The 64-byte signature is `r || s`; ordinary transaction signatures append the selected `0x41` sighash byte. Follow the pinned BCH reference for exact transaction-digest construction. Deterministic signing uses the BCH-recommended modified RFC6979 nonce construction, including the exact 16-byte algorithm domain `Schnorr+SHA256  ` with two trailing ASCII spaces. Straight ECDSA RFC6979 and BIP340 are not substitutes. Self-verification before release is a runtime check; independent fixed positive/rejection/signing vectors remain necessary evidence.

## Password KDF and separated keys

The protected unlock channel is defined by [LocalProtocol](LocalProtocol.md). Read the inherited nonterminal input to EOF, with a hard limit of 1,024 bytes. New and rotated passphrases contain 16 through 1,024 raw bytes; unlocking preserves the exact nonempty input bytes rather than silently changing an established passphrase. Its exact bytes are the KDF input: do not trim whitespace, remove a final newline, require UTF-8, normalize Unicode or replace input bytes. Reject a terminal as the inherited unlock-input source; never accept the passphrase through arguments, environment variables or ordinary results/logs. Whitespace/newlines are actual passphrase bytes. This channel does not implement a protected terminal-echo UI.

The only v1 password-KDF profile is Argon2id version 1.3 (`0x13`), with `m = 65,536 KiB`, `t = 3`, `p = 4`, a 16-byte salt and a 32-byte output. Argon2's optional secret and associated-data inputs are empty. This is RFC 9106's second recommended parameter profile. Four lanes are part of the algorithm; an implementation may schedule them without four simultaneous OS threads. Unknown or different parameters require an explicit supported format/migration, not an automatic downgrade or silent recalibration.

Generate a new random KDF salt when establishing an unlock-key epoch: wallet creation, passphrase change, or independently protected recovery-package export. The salt remains stable across ordinary snapshot publications in that epoch. Run Argon2id once per successful unlock or new epoch, not once per block/snapshot. Keep its output only in process memory while unlocked.

Derive the encryption key with HKDF-SHA-256:

```text
root = Argon2id(passphrase_bytes, kdf_salt, m=65536, t=3, p=4, output=32)
prk  = HKDF-Extract(salt=wallet_id[16], IKM=root[32])
info = purpose_label || network_tag_u32_le[4] || recovery_generation[16]
key  = HKDF-Expand(PRK=prk, info=info, L=32)
```

The exact purpose labels are the ASCII bytes `olivine/custody/v1/snapshot` followed by one NUL byte for snapshot kind `1`, and `olivine/custody/v1/recovery` followed by one NUL byte for recovery kind `2`. Network tags are the four-byte little-endian enum above, not the network's wire-message magic. `wallet_id` and `recovery_generation` are independently generated public 16-byte opaque identities. Separate future uses require different explicit HKDF labels; never reuse the snapshot encryption key as an integration credential or journal MAC key. HKDF is key separation, not password stretching.

## Encrypted envelope

Use XChaCha20-Poly1305 with a 32-byte key, a fresh random 24-byte nonce per encryption/publication and the complete 16-byte tag. The construction uses HChaCha20 and the IETF ChaCha20-Poly1305 composition in the pinned references. The XChaCha reference is an expired Internet-Draft, not an RFC or a claim of IETF endorsement.

The public header is exactly 128 bytes. Every multibyte integer in this header is unsigned little-endian. All header bytes, including reserved/version fields, form the AEAD associated data without reserialization.

| Offset | Size | Field and v1 value |
| --- | --- | --- |
| 0 | 8 | Magic, ASCII `OLIVCST1` |
| 8 | 2 | Envelope version, `1` |
| 10 | 2 | Header length, `128` |
| 12 | 4 | Network tag: `1` mainnet or `2` chipnet |
| 16 | 16 | Opaque wallet ID |
| 32 | 16 | Opaque recovery-generation ID |
| 48 | 1 | Cipher ID, `1` = XChaCha20-Poly1305 |
| 49 | 1 | KDF ID, `1` = Argon2id |
| 50 | 1 | Argon2 version, `0x13` |
| 51 | 1 | Purpose kind: `1` snapshot or `2` recovery package |
| 52 | 4 | Argon2 memory in KiB, `65536` |
| 56 | 4 | Argon2 iterations, `3` |
| 60 | 4 | Argon2 lanes, `4` |
| 64 | 16 | Unlock-key-epoch KDF salt |
| 80 | 24 | Fresh random XChaCha nonce |
| 104 | 8 | Source snapshot sequence |
| 112 | 8 | Ciphertext length `N`, excluding the authentication tag |
| 120 | 4 | Plaintext schema version, `1` |
| 124 | 4 | Reserved, zero |
| 128 | `N` | Ciphertext |
| `128 + N` | 16 | Complete Poly1305 authentication tag |

The exact file length is `144 + N`, and `0 < N <= 67,108,864` bytes. Reject trailing bytes, truncation, unknown flags/IDs/versions, unsupported parameters and mismatched expected identity/network before admitting state. Check these public bounds before KDF allocation; header authentication still occurs only after key derivation. A smaller configured allocation/resource limit reports unavailable state, never an empty wallet or a consensus-invalidity verdict.

Fresh nonces come from qualified OS entropy; no disk-only mutable counter is used for nonce uniqueness. Entropy failure prevents encryption/publication. Recovering an old snapshot does not reuse its stored nonce when writing new content. Copying the same ciphertext for a backup is not a new encryption. Password rotation generates a fresh salt and nonce, derives a new key, authenticates the complete current state and publishes it atomically. It does not change wallet keys or recall copies encrypted under the old passphrase.

Verify the complete tag before releasing or parsing plaintext. No unauthenticated partial state may alter readiness, authority or relay behavior. A successful tag proves integrity under the supplied key; it does not prove freshness, the absence of older snapshots or independence from a compromised host. Clear secret buffers where practical without claiming guaranteed erasure or locked memory from safe Rust alone.

## Snapshot plaintext schema

Reuse the bounded owned UTF-8 JSON codec needed by the local protocol; do not add a second general database/serialization framework. Select its fixed snapshot limit profile: 64 MiB total plaintext, 65,536 entries per array, nesting depth 32, 128 members per object, 128 decoded UTF-8 bytes per key, 65,536 decoded UTF-8 bytes per string and at most 4,194,304 total values. This is distinct from the smaller wire-frame and 1,024-entry array bounds; transport limits must not accidentally become lifetime request-history limits. Exhausting snapshot capacity stops new dependent effects without pruning retained bindings/liabilities or claiming an empty wallet. The root object has the ordered fields below. Writers emit this order, no insignificant whitespace and lowercase hexadecimal. Readers reject duplicate/unknown fields, malformed UTF-8, floating-point values, invalid enum values, duplicate identities/outpoints and cross-record inconsistencies. Object order is not an authority shortcut: validation must inspect every required field. The authenticated raw envelope does not require a separate JSON-canonicalization algorithm.

Opaque wallet/account/integration/operation/allocation IDs are exactly 16 bytes, encoded as 32 lowercase hexadecimal characters. Principal/grant aliases and credential references follow [ProtocolRecords](ProtocolRecords.md); their role names do not introduce extra independently allocated IDs. Request keys are exactly 32 bytes, encoded as 64 lowercase hexadecimal characters. Hashes and secret/MAC-key material are fixed-width hexadecimal of their stated byte lengths. Persisted unsigned integers use canonical decimal strings (`0` or a nonzero digit followed by digits), with two explicit exceptions: the root `schema_version` is the JSON integer `1`, and a record's network-profile enum is the JSON integer `1` or `2`, matching LocalProtocol. Boolean values are JSON booleans. Optional fields are present with `null` when absent, not omitted. A chain point is `{height, hash}` using a u32 height and the 32-byte header hash in internal/wire order. The envelope's `N` limit bounds the complete object; record-specific field bounds also apply. Root schema version `1` encodes exactly local-protocol version `1` and logical-state version `1`; there are no additional independently mutable version fields.

| Order | Root field | Ordered record fields and invariant |
| --- | --- | --- |
| 1 | `schema_version` | Integer `1`. |
| 2 | `wallet` | `account_id`, `seed`, `derivation_profile`, `birthday`, `receive_next`, `change_next`, `discovery_complete`, `authority_history_complete`, `default_policy`, `policy_revision`, `last_effect_utc`, `account_restriction_revision`, `spending_gate`, `recovery_state`. `seed` is 32 bytes; derivation profile is `bip44-v1` with the network-selected fixed path above; only account zero exists. `default_policy` is `autonomous` or `approvalRequired`; `recovery_state` is `enabled` or `restricted`. Revision/time fields are u64 values. The spending-gate record and effect barriers follow [ProtocolRecords](ProtocolRecords.md). |
| 3 | `chain_view` | `selected_tip`, `wallet_scan_tip`, `rule_profile_id`, `last_peer_observation`, `scan_complete`, `availability`. Tip values are chain points, with `wallet_scan_tip = null` before the birthday block is scanned. `rule_profile_id` is exactly `olivine-bch-agent-chain-v1`. Observation and availability records are defined below and bind [ChainProfile](ChainProfile.md); a local wall-clock timestamp is not an independent freshness guarantee. |
| 4 | `owner_reference` | `credential_id`, `generation`, `key_commitment`. The owner credential ID is the all-zero 16-byte owner principal; generation is fixed at `1`. `key_commitment` is defined below. The raw owner bootstrap key is deliberately absent; its protected external file and locked-state authentication belong to [LocalProtocol](LocalProtocol.md). |
| 5 | `integrations` | Integration records ordered by integration ID: the stable integration/principal ID, credential generation, usable 32-byte MAC key, status and recovery-generation binding. The key must be encrypted here because the selected HMAC challenge protocol needs a usable key, not only an irreversible verifier. The exact credential fields and ID aliases are owned by [ProtocolRecords](ProtocolRecords.md); no additional credential ID is invented here. |
| 6 | `grants` | Grant records ordered by ID: integration/account bindings, capabilities, expiry, revocation and grant/policy/recovery generations. Preserve full-account and later-deposit authority according to [LocalProtocol](LocalProtocol.md); no budget field is invented by this format. |
| 7 | `request_bindings` | Requester namespace, 32-byte request key, method, normalized payload digest and retained target/result reference. A binding is immutable after publication; same key plus changed payload conflicts. The protocol owns normalization and exact record fields. |
| 8 | `address_allocations` | Allocation ID, account ID, receive/change chain, actual child index, compressed public key and P2PKH script, with its retained request binding. Validate derived public key/script against the wallet seed before use. Persist allocation and frontier advancement together before reveal. |
| 9 | `utxos` | Ordered fields `outpoint`, `amount_sat`, `asset_kind`, `script_hex`, `chain`, `child_index`, `creation_point`, `coinbase`, `reserving_operation_id`, using the corresponding shared Outpoint/amount/chain-point/ID types. `asset_kind` is `plainBCH` or `tokenBearing`; `script_hex` retains exact serialized output bytecode, including the token prefix when present, and the derivation path identifies its underlying owned P2PKH locking script. Token-bearing records retain native value for explicit unsupported-asset projections but have no reservation and are never selected for spending. Only known plain non-token owned P2PKH outputs are spendable. Order by internal txid bytes then output index. |
| 10 | `operations` | Operation ID and request/integration/grant bindings; canonical recipient/amount; selected input outpoints with their known amounts/scripts/key paths; change allocation; fee; preparation chain point; state; exact approval binding if required; immutable signed bytes/txid when present; relay admission/attempt records and remaining same-byte relay allowance; confirmation/conflict observations and unresolved liability. The exact typed durable operation record and enums are owned by [LocalProtocol](LocalProtocol.md). |
| 11 | `block_undo` | Rows ordered by height and internal block-hash bytes, each with `block`, `created_outpoints`, `spent_utxos`, `operation_observations`. `block` is a chain point; created outpoints and complete prior spent-UTXO rows use the UTXO schema. Each operation-observation row contains `operation_id`, `previous_confirmation` and `previous_conflict`, each observation nullable and otherwise a chain point plus observed transaction ID. Undo changes only chain-derived views; it must not rewind grants/revocations, request bindings, revealed-address frontiers, signing/relay admission history or retransmission counters. |

The `wallet` row above is the single source of its field order; ProtocolRecords supplies the referenced field types without appending an independently ordered copy. The credential, grant, binding and operation tables deliberately use the same typed records as [ProtocolRecords](ProtocolRecords.md), the field-level source of truth for LocalProtocol's durable records. Arrays use the stated stable ordering, otherwise ID order. A state object inconsistent with its authenticated header or with a referenced record is rejected, not repaired by dropping rows. The source snapshot sequence starts at one and increases with each authoritative publication; it detects local continuity errors within retained history, not adversarial restoration of a complete older store.

`discovery_complete` means the wallet retains the complete set/range of addresses it has issued; `scan_complete` separately means all blocks from the birthday through the selected tip have been coherently scanned. `authority_history_complete` means execution/authority history is intact from wallet creation, including retained bindings and liabilities. New wallet creation establishes this flag; ordinary intact-state restart preserves it. A seed recovery package never establishes it, and an owner `enable_wallet` command cannot manufacture missing evidence. `recovery_state = restricted` gates dependent effects regardless of any retained grant.

`last_peer_observation` is `null`, or `{tip, observed_utc}` with an accepted-profile chain point and u64 local Unix-second observation time. `availability` is exactly one of `unavailable`, `catchingUp`, `current`, `unsupported` or `clockUncertain`. `current` requires coherent selected/scan tips and the profile's current admission/readiness prerequisites; a peer observation alone does not prove global chain freshness. The wallet-level `last_effect_utc` is the nondecreasing effect barrier owned by ProtocolRecords; block undo never decreases it.

The encrypted owner commitment is `SHA256(ASCII("olivine/owner-bootstrap/v1") || 0x00 || bootstrap_key[32])`. After successful decryption, compare it with the separately loaded bootstrap key before opening unlocked authority. This detects an accidental mismatched key file while retaining an exactly 32-byte external bootstrap file and fixed owner generation `1`. The selected profile has no ordinary online owner-key rotation; recognized bootstrap loss/mismatch uses restricted recovery. A commitment in rollbackable state does not establish adversarial rollback detection.

## Publication and recovery behavior

Use one exclusive writer and a whole-state snapshot initially. Write a complete sibling temporary file, flush/sync it, rename it over the data file and sync the parent directory before acknowledging the authoritative transition. A post-replacement synchronization failure is uncertain durability: stop dependent effects and validate the file on recovery. Stale temporary files do not override the committed path. Filesystem qualification must preserve this uncertainty distinction; it is not proof of physical power-loss durability on every storage stack.

Publish request binding, reservation, address/frontier, grant/revocation and payment/relay state in the same relevant authoritative transition. Do not release a new address, signing result or relay admission before its record is durably committed. Ordinary intact-state startup is locked until owner unlock plus state/chain reconciliation, after which valid existing grants may resume. Startup alone does not introduce a new approval or spending ceiling.

A seed, path and birthday do not prove complete BIP32 discovery after allocation-frontier loss. A finite empty gap may miss previously revealed later addresses, their funds and future deposits. Keep current frontiers in the live snapshot and recovery export where available. After loss, report incomplete discovery and require an explicit externally supplied range/frontier or recovery procedure; do not equate a finite gap with zero funds or complete account history.

Recognized restore/clone, incomplete or corrupt history, and ambiguous durability enter restricted recovery. Disable old grants and preserve every known signing/relay liability. An ordinary intact recorded uncertain payment instead retains its account spending gate while reconciliation continues. Missing chain/mempool evidence does not prove that a signature was never produced or relayed. A block reorganization never resets relay allowance or automatically reissues payment.

Whole-store adversarial rollback can restore an older valid ciphertext, sequence and authority together. This software-custody profile trusts the operator, OS and intact authoritative store; it does not claim detection without an independent nonrollback anchor. Encryption, authentication and sequence numbers do not create such an anchor. Safe std Rust also does not establish same-user isolation, locked memory, core-dump exclusion or guaranteed secret erasure.

## Initial recovery package

A recovery package uses the same envelope, purpose kind `2`, the distinct recovery HKDF label, a fresh KDF salt and nonce, and an explicitly supplied recovery passphrase through the protected channel. It is not a live snapshot. Its plaintext root fields, in order, are:

1. `schema_version`: JSON integer `1`.
2. `account_id`: the 16-byte source account ID.
3. `seed`: the 32-byte BIP32 seed.
4. `derivation_profile`: `bip44-v1`; the envelope's network fixes the account path.
5. `birthday`: the original profile's fixed checkpoint height/hash, validated against the selected network profile; restoration never substitutes the current tip.
6. `receive_next` and `change_next`: the source's exclusive allocation frontiers.
7. `frontiers_complete`: whether the exported source actually had complete allocation history.
8. `source_snapshot_sequence`: the exported snapshot sequence, matching the envelope.
9. `source_snapshot_hash`: SHA-256 of the complete source snapshot file, including its public header, ciphertext and tag.
10. `authority_history_complete`: always `false` for this recovery-package kind.

This package carries no integration keys, grants, approvals, request history, relay allowance or payment-operation history. Its sequence/hash identify the source it describes; possession of a package does not establish that source was the latest state ever used. Export receipt/handling must make this limitation explicit. Restoring it enters restricted recovery with a fresh recovery-generation identity and disabled old authority. It can recover discoverable keys/funds within established ranges, not unknown liabilities or an assurance of complete history. The owner must resolve the recovery restrictions before reauthorizing autonomous same-seed spending.

## Reference and proof boundary

[References/cryptography.json](References/cryptography.json) records exact SHA-256 digests and byte lengths of the retrieved primary sources. RFC 9106's Argon2id vector has its own 32-KiB test parameters; it must not be mislabeled as a vector for the selected 64-MiB production profile. BCHN's fixed BCH Schnorr positive/rejection and deterministic-signing data are used instead of an unavailable historical sipa CSV or BIP340 vectors. The separate [BCH signature-digest fixture](../tests/fixtures/bch-sighash-v1.json) supplies public synthetic, independently serialized exact `0x41` preimages/digests, without any key or signature. Upstream randomized sighash cases retain their full 32-bit hash-type and zero-input-amount caveats; they are not mislabeled as exact `0x41` wallet vectors. SEC 2, BIP44 and SLIP44 supply parameters/structure rather than a complete implementation test suite.

Before dependent implementation acceptance, prepare fixed independently checked synthetic fixtures for the complete envelope, selected KDF profile, network/path binding, rotation, recovery package and tampering/rejection behavior. This specification and inventory do not claim those fixtures are already extracted, executed or qualified. No real seed, passphrase, private key or funded state belongs in examples or test artifacts.
