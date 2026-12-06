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

## Using it

libkeychain is not on crates.io. Depend on it by git, at the rev the
other libraries you use pin (libdevice, libmobile, libhardline), so that
Cargo builds one copy:

```toml
[dependencies]
libkeychain = { git = "https://github.com/flankrapp/libkeychain", tag = "v0.1.0", features = ["macos-keychain"] }
```

| Feature | What it adds |
| --- | --- |
| (none) | `vault` (the key-vault traits), `engine` (the key-store engine over a `Backend`) and `adapter` (any `Backend` as a `KeyVault`) |
| `macos-keychain` | `macos`: the login Keychain as a `Backend` (`KeychainBackend`) and as a `BlobStore` (`KeychainBlobs`); empty off macOS |
| `memory` | `memory`: `MemoryBackend`, in memory with a simulated device lock, for tests and scripted runs |

A command-line program on macOS keeps its Noise static key and a small
blob in the login Keychain:

```rust
use libkeychain::adapter::{EngineVault, NoiseKind};
use libkeychain::macos::{KeychainBackend, KeychainBlobs};
use libkeychain::vault::{BlobStore, KeyVault, with_key};

struct MyApp;
impl NoiseKind for MyApp {
    const KIND: &'static str = "my.app.noise.x25519.v1";
}

let vault = EngineVault::<MyApp, _>::new(KeychainBackend::named("my.app")?);
let public = vault.generate("noise.static")?;
let shared = with_key(&vault, "noise.static", |key| key.dh(&peer_public))?;

let blobs = KeychainBlobs::new("my.app");
blobs.put("remotes", b"version = 1\n")?;
```

Keys are in service `my.app.keys` and blobs in service `my.app`. The
private key never leaves the store: `with_key` lends it for one call.
A program built with cargo is signed anew on each build, so macOS asks
once to allow access after a rebuild, and from a session that cannot
show that prompt (ssh, an agent's shell) a write fails with
`errSecInteractionNotAllowed`.

## License

Licensed under either of the Apache License, Version 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option.

## Architectural decisions

| Document | Date | Status | Decision |
| --- | --- | --- | --- |
| [Extracting libkeychain, the one copy of the key-store code, from libdevice, libmobile and libhardline](docs/design/20261205_01_LIBKEYCHAIN_EXTRACTION_PLAN.md) | 2026-12-05 | In implementation | One public crate holds the vault traits, the key-store engine behind a `Backend` trait, and the macOS Keychain stores; libdevice, libmobile (keeping Android's Keystore) and libhardline (gaining a `keychain` feature for command-line programs) move onto one pinned rev with their APIs unchanged; approved by the owner and being implemented. |
