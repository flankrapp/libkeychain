# libkeychain

libkeychain is the one copy of the key-store code shared by libdevice,
libmobile and libhardline. It holds the key-vault traits a key's user
takes (`KeyVault`, `BlobStore`, `NoiseKey`), so that a command-line
program and a mobile or desktop app hand the same code different stores;
the key-store engine that seals keys of a kind into a platform store; the
backend trait that a platform store (the macOS Keychain here, Android's
Keystore in libmobile) implements; and the macOS Keychain stores.

Because every user pins the same rev, Cargo builds one copy of this code
in any program, however many of these libraries it uses.

## License

Licensed under either of the Apache License, Version 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option.

## Architectural decisions

| Document | Date | Status | Decision |
| --- | --- | --- | --- |
| [Extracting libkeychain, the one copy of the key-store code, from libdevice, libmobile and libhardline](docs/design/20261205_01_LIBKEYCHAIN_EXTRACTION_PLAN.md) | 2026-12-05 | In implementation | One public crate holds the vault traits, the key-store engine behind a `Backend` trait, and the macOS Keychain stores; libdevice, libmobile (keeping Android's Keystore) and libhardline (gaining a `keychain` feature for command-line programs) move onto one pinned rev with their APIs unchanged; approved by the owner and being implemented. |
