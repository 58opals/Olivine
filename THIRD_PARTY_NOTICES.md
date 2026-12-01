# Third-party notices

Olivine implements its wallet, protocol, storage, runtime and installer in safe Rust using the Rust standard library. The macOS wallet window uses Olivine's Swift code and Apple's system SwiftUI framework. It connects to the Rust wallet over a private pipe. Olivine has no third-party Cargo or Swift package dependencies and includes no vendored third-party implementation code.

Published specifications, protocol documentation and reference implementations are used for compatibility and independent verification. They are not linked dependencies. Olivine's SHA-256 implementation follows [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4).

The source tree carries literal cryptographic and BCH arithmetic known-answer data for offline verification. The [reference inventories](Documentation/References/README.md) and the source tree's `tests/fixtures/README.md` identify the original sources, immutable revisions and content digests. The standalone archive includes the inventories with the product documentation.

The 2,048-word BIP39 English list is included unmodified as reference data. It comes from bitcoin/bips revision `9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39` with SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`. BIP39 is by Marek Palatinus, Pavol Rusnak, Aaron Voisine, and Sean Bowe, under the MIT terms reproduced in [LICENSE](LICENSE). [BIP39 specification](https://github.com/bitcoin/bips/blob/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/bip-0039.mediawiki) · [English list](https://github.com/bitcoin/bips/blob/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/bip-0039/english.txt)

Earlier releases that used external crates retain their notices and license texts in the corresponding release revision.

## Unicode normalization data

BIP39 seed passphrase normalization uses property data from [UnicodeData 18.0.0](https://www.unicode.org/Public/18.0.0/ucd/UnicodeData.txt). Olivine includes the required decomposition and combining-class data as a compact table. Its normalization implementation uses safe Rust. The data carries the Unicode License V3 below.

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2026 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```
