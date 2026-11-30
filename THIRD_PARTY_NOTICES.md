# Third-party notices

Olivine has no third-party Cargo dependencies and includes no vendored third-party implementation code. Its functionality is implemented in pure Rust using the Rust standard library.

Published specifications, protocol documentation and reference implementations are used for compatibility and independent verification. They are not linked dependencies. Olivine's SHA-256 implementation follows [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4).

The source tree carries literal cryptographic and BCH arithmetic known-answer data for offline verification. The [reference inventories](Documentation/References/README.md) and the source tree's `tests/fixtures/README.md` identify the original sources, immutable revisions and content digests. The standalone archive includes the inventories with the product documentation.

The 2,048-word BIP39 English list is included unmodified as reference data. It comes from bitcoin/bips revision `9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39` with SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`. BIP39 is by Marek Palatinus, Pavol Rusnak, Aaron Voisine, and Sean Bowe, under the MIT terms reproduced in [LICENSE](LICENSE). [BIP39 specification](https://github.com/bitcoin/bips/blob/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/bip-0039.mediawiki) · [English list](https://github.com/bitcoin/bips/blob/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/bip-0039/english.txt)

Earlier releases that used external crates retain their notices and license texts in the corresponding release revision.
