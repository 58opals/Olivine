# Agent-runtime reference and vector inventory

The wallet runtime is specified, not implemented. [Primitive APIs](../Primitives.md) and [linear contextual-header validation](../ChainProfile.md#implemented-linear-validator-api) implement selected foundations. These inventories freeze reference inputs for independently implemented pure Rust behavior; they do not adopt upstream code, build dependencies or live services.

| Manifest | Scope |
| --- | --- |
| [chain.json](chain.json) | BCHN v29.2.0 and immutable specification/QA revisions; two bounded network profiles; source hashes; ASERT vector files; authenticated historical context, descendants and complete-block fixture facts |
| [cryptography.json](cryptography.json) | Curve/derivation/address/signature specifications and vectors; password KDF, key separation and authenticated-encryption primitives; exact source-byte lengths and SHA-256 |
| [interfaces.json](interfaces.json) | Immutable MCP revision, JSON/JSON-RPC and HMAC references, framing/credential/request/state conformance inventory |

Source digests cover the exact retrieved response-body bytes, without line-ending or whitespace normalization. Git content is pinned to full commit IDs where available; RFC documents have fixed identities. An unversioned author page is content-pinned by its stated hash, not treated as permanently immutable. A missing or changed source is a review condition; never silently replace its digest or substitute a related algorithm/network.

The chain manifest additionally pins exact text and decoded-byte digests for packaged hexadecimal fixtures in [tests/fixtures](../../tests/fixtures/README.md). Historical data-provider responses supply public bytes; independently recomputed hashes/linkage bind those bytes to checkpoints declared by the pinned BCH reference. Provider-reported difficulty, height, work and network labels do not become independent authority.

Cryptographic inventories distinguish algorithm inputs from product-profile inputs. For example, RFC 9106's Argon2id known answer uses its documented test parameters; it is not a known answer for the selected 64-MiB custody profile. The BCH signer uses BCH Schnorr vectors, not BIP340. ASERT arithmetic vectors do not by themselves prove chipnet's separate half-life/minimum-difficulty admission wrapper. A checksum-only CashAddr string is not necessarily an accepted payment destination.

Before accepting a dependent implementation, extract the selected public literals into bounded static fixtures and independently verify complete inputs/expected outputs. This includes the first-party custody envelope, selected KDF/account paths, authentication transcript, typed request bindings, state publication and rejection cases. Those combined product fixtures are an implementation acceptance obligation; the inventory does not claim they have all been extracted or executed. Do not copy upstream implementation/test machinery or derive every expected answer from Olivine itself.

Repository builds/tests and shipped operation must work offline without fetching these references or invoking an external cryptographic executable. Optional development-time reference tools may prepare or cross-check static public fixtures; their availability is not a package dependency or a condition for running the completed tests. Never place production recovery material, actual credentials, live wallet state or private implementation guidance in this collection.
