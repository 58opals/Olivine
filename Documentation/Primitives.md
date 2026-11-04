# Implemented cryptographic primitives

Olivine's Rust library contains the following independently implemented primitives, with no third-party crates or unsafe code. These APIs implement selected algorithms; the separate runtime specification owns wallet/service and production-security acceptance.

| Module | One-shot API | Streaming API and output |
| --- | --- | --- |
| `hash` | `sha256(bytes)`, `sha256d(bytes)` | `Sha256::new/update/finalize`; 32-byte arrays |
| `sha512` | `sha512(bytes)` | `Sha512::new/update/finalize`; 64-byte array |
| `ripemd160` | `ripemd160(bytes)` | `Ripemd160::new/update/finalize`; 20-byte array |
| `hmac` | `hmac_sha256(key, bytes)`, `hmac_sha512(key, bytes)` | `HmacSha256` and `HmacSha512`, constructed with a key; complete 32-/64-byte tags |
| `hkdf` | `hkdf_sha256_extract(salt, input_key_material)`; `hkdf_sha256_expand(&prk, info, output)` | 32-byte extracted key; expand writes at most 8,160 bytes into caller storage |
| `blake2b` | `blake2b(bytes, output_length, key)` | `Blake2b::new(output_length, key)/update/finalize`; exact-length byte vector |
| `secp256k1` | `public_key(secret32)`, `validate_public_key(public33)`, `add_secret_tweak(secret32, tweak32)` | Compressed keys; field/scalar/group arithmetic owned internally |
| `schnorr` | `sign(secret32, digest32)`, `verify(public33, digest32, signature64)` | BCH Schnorr with its exact modified RFC6979 nonce domain and quadratic-residue rule |
| `cashaddr` | `encode(network, hash160)`, `decode(network, address)`, `hash160(bytes)`, `p2pkh_script(hash160)` | Explicit mainnet/chipnet plain 160-bit P2PKH profile |
| `argon2id` | `derive(password, salt, secret, ad, Params, output)` | Version `0x13`, bounded allocation, sequential synchronized lanes; caller output unchanged on failure |
| `chacha20poly1305` | `seal(key32, nonce24, aad, plaintext)`, `open(key32, nonce24, aad, sealed)` | XChaCha20-Poly1305; complete 16-byte tag appended, authenticated before plaintext allocation/release |

SHA-256, SHA-512 and RIPEMD-160 have `Default` equivalent to `new`. Streaming engines use fixed-size message buffers and consume themselves at finalization. Their encoded message-length counters are checked; an unrepresentable message panics instead of silently wrapping. They do not retain the complete input. `Blake2b` allocates only its bounded 1–64-byte result at finalization.

HMAC returns the complete tag. Protocol-specific truncation and constant-time comparison belong to the consuming protocol; these APIs do not silently accept a shortened authenticator. HKDF-SHA-256 follows extract/expand semantics, including an empty salt and valid zero-length output. More than `255 * 32` output bytes returns `OutputLengthExceeded` **before any output byte changes**. HKDF separates strong keys and is not a password-stretching function.

The BLAKE2b profile is sequential, unsalted and unpersonalized, with digest lengths 1–64 bytes and optional keys 0–64 bytes. Constructor and one-shot calls reject unsupported lengths with `ParameterError`. Digest length is part of the BLAKE2b initialization parameters: a 32-byte digest is not a truncation of the 64-byte hash. Empty updates and exact final blocks, including the padded key block, preserve final-block semantics. Tree hashing and other BLAKE variants are outside this API.

secp256k1 secrets are exactly in `1..order`; tweaks are below the order and may be zero, while a zero resulting secret is refused. Compressed-key parsing checks the field bound and curve point. Multiplication uses a fixed step schedule and masked point selection without secret-indexed tables. These source properties and known answers do not qualify generated machine code or supported-target side-channel behavior. BCH Schnorr uses the raw 32-byte message in its deterministic nonce input and the exact `Schnorr+SHA256  ` domain with two trailing spaces; it is not BIP340. Invalid field/scalar values, nonce residue, infinity and changed-message cases are rejected.

CashAddr requires its explicit selected prefix, valid checksum/version/length/padding, and plain P2PKH type. It rejects mixed case, prefixless, wrong-network, token-aware and other address types; valid all-uppercase input normalizes through the returned payload. The wallet privately derives BIP32 at the fixed network/account paths in [WalletFormat](WalletFormat.md), including hardened leading-zero cases and non-hardened invalid-candidate skip/frontier handling. There is no exported extended-key or general HD-derivation API.

The bounded Argon2id primitive accepts lanes 1–4, iterations 1–10, memory from `8 * lanes` through 65,536 KiB, salt 8 bytes through 1 MiB, other inputs at most 1 MiB each and output 4–1,024 bytes. The [wallet envelope](WalletFormat.md) selects only its exact 64-MiB/three-pass/four-lane/32-byte profile, with empty optional secret/AD. The AEAD module also exposes HChaCha20 and IETF ChaCha20-Poly1305 for their defined primitive contracts/vectors; counters reserve block zero for the Poly1305 key and refuse message overflow. `open` releases no unauthenticated plaintext. Safe Rust does not imply protected memory or guaranteed secret erasure.

## Independent conformance data

[The cryptographic inventory](References/cryptography.json) pins the primary specifications and upstream vector inputs. Runtime test execution uses only packaged literals and Rust's standard library:

- SHA-512 and RIPEMD-160 use published RFC/author answers, million-byte streaming and independent padding/block-boundary digests in `hash-primitives-v1.tsv`.
- HMAC covers RFC 4231 cases 1–7 for SHA-256/SHA-512, including long keys and the explicit published truncated-case prefix. HKDF covers RFC 5869 SHA-256 A1–A3, empty material, block/output boundaries and a complete independent 8,160-byte output fixture. Oversize rejection checks unchanged caller storage.
- BLAKE2b packages only the 512 literal keyed/unkeyed BLAKE2b cases from the pinned KAT collection, plus independently generated variable-digest/key/final-block cases. Tests vary streaming partitions and include empty updates and invalid parameters.

Expected results are not generated by Olivine at test time. Optional development-time reference tools are not linked, vendored or invoked by Cargo tests. Functional conformance does not establish side-channel resistance, protected memory, guaranteed secret erasure or correctness of future compositions; the [runtime specification](AgentRuntime.md) retains their separate acceptance requirements.
