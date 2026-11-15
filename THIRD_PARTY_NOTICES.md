# Third-party notices

Olivine has no third-party Cargo dependencies and includes no vendored third-party implementation code. Its functionality is implemented in pure Rust using the Rust standard library.

Published specifications, protocol documentation and reference implementations are used for compatibility and independent verification. They are not linked dependencies. Olivine's SHA-256 implementation follows [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4).

The source tree carries literal cryptographic and BCH arithmetic known-answer data for offline verification. The [reference inventories](Documentation/References/README.md) and the source tree's `tests/fixtures/README.md` identify the original sources, immutable revisions and content digests. The standalone archive includes the inventories with the product documentation.

Earlier releases that used external crates retain their notices and license texts in the corresponding release revision.
