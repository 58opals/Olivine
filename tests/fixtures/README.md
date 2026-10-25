# BCH mainnet header fixtures

`mainnet-970893-970900.hex` contains eight consecutive mined BCH mainnet headers, in wire order, one 160-character hexadecimal record per line. They were captured from a BCH mainnet peer and independently checked for double-SHA256 hashes, linkage and proof of work using Python integer arithmetic. No runtime network access or mining is needed by the tests.

The preceding trusted checkpoint is height **970892**, displayed hash `000000000000000000e76270e57f4ebbd2b282db46a1695984935126c0a68cd8`, also listed in [BCHN mainnet chain parameters](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/master/src/chainparams.cpp). The checkpoint itself is not a fixture record.

| Height | Displayed block hash | nBits |
| --- | --- | --- |
| 970893 | `0000000000000000002d7e2e530101deda516d7e0d85e0c3df7e28dac7b858ca` | `0x18022604` |
| 970894 | `000000000000000000cfe33403b6ce3e123c990a96b40831c174c6cbeb8098fb` | `0x18022679` |
| 970895 | `0000000000000000022696aac063a0a9ff89c741019af787033c437bfedc7f00` | `0x18022789` |
| 970896 | `000000000000000001029c54bca58063da30f599e06b4dfe260e0955adbe1189` | `0x1802285e` |
| 970897 | `000000000000000001a232cc6b867c408c577bb9d5f30d328ea0fcde6144f957` | `0x18022737` |
| 970898 | `0000000000000000006259fb6a3466e3636164c3de9f3dab55e175afc487ae8e` | `0x180226d4` |
| 970899 | `00000000000000000056107cee3995c1cf933b19634d7abe52d0c341924dbc52` | `0x180225fd` |
| 970900 | `000000000000000001404b6e41143ed15e699ac14cf46225898e43071ff544c2` | `0x180225c1` |

These public blockchain bytes are fixtures, not an independent assertion of the required difficulty or full consensus validity. The proof-of-work checks verify each header against its declared target and the BCH mainnet proof-of-work limit. The tests deliberately mutate selected fields to exercise rejection paths.
