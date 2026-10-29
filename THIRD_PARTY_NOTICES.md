# Third-party notices

Olivine has no third-party Cargo dependencies and includes no vendored third-party implementation code. Its functionality is implemented in pure Rust using the Rust standard library.

Published specifications, protocol documentation and reference implementations are used for compatibility and independent verification. They are not linked dependencies. Olivine's SHA-256 implementation follows [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4).

Selected literal cryptographic and BCH arithmetic known-answer data is packaged for offline verification. The [reference inventories](Documentation/References/README.md) and [fixture provenance](tests/fixtures/README.md) identify the original sources, immutable revisions and exact content digests. No upstream implementation or test framework is included.

Earlier releases that used external crates retain their notices and license texts in the corresponding release revision.
