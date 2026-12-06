---
title: Extracting libkeychain, the one copy of the key-store code, from libdevice, libmobile and libhardline
date: 2026-12-05
status: In implementation
covers:
  - "A new public project, ~/src/libkeychain (github.com/flankrapp/libkeychain,
    MIT OR Apache-2.0), one crate, `libkeychain`"
  - "What it holds: the key-vault traits from libhardline-core (`KeyVault`,
    `BlobStore`, `NoiseKey`, `VaultError`, `check_name`, `with_key`,
    `NoiseSecret`, `MemoryVault`); the key-store engine that libdevice and
    libmobile each carry an identical copy of (`SecretKey`, `generate`,
    `public`, `with_key`, `delete`), made generic over a `Backend` trait;
    the macOS login-Keychain stores from libdevice; and an adapter that
    gives any engine backend as a `KeyVault`"
  - "How libdevice, libmobile and libhardline move onto it with their APIs
    unchanged, at patch bumps, all pinning one rev so that one copy is
    built; libhardline gains a `keychain` feature for command-line
    programs"
  - "The Mac implementation moves to libkeychain; the Android
    implementation stays in libmobile, which takes the traits from
    libkeychain"
  - "Not covered: the data-protection Keychain and signing (later, once
    there is an Apple signing identity); changes to Android's Keystore
    code itself; libmorph's own changes,
    which are its desktop keychain plan's; publishing to crates.io"
sources:
  - "The owner, 2026-12-05: \"both libmorph and libhardline need a version of the keychain code, each should have it enabled by feature with an adaptive trait (this handles the pure cli and mobile/desktop app cases), we don't need to too active versions of the code running ... (or we can move the actual logic into another repository used that way)\"; \"the plan would be more like a libkeychain used alongside the other crates which both libdevice and libhardline depend on, if the name is a bad conflict we can give it a different name\"; \"yes, let's put it in flankrapp and make it public (MIT/Apache-2 Rust-style license)\"; \"the Android implementation stays in libmobile with the traits now coming from libkeychain, the Mac implementation moves to libkeychain\""
  - libdevice v0.1.4 (7362747), read 2026-12-05: src/key_store.rs (the engine, 454 lines, with `ENGINE_SOURCE`), src/key_store/vault.rs (`Vault`: the login Keychain, service `<namespace>.keys`, data `[flags][envelope]`; the test vault), src/secure_store.rs (`SecureStore`: one generic password per blob, and the raw `keychain` module)
  - libmobile 0.5.5 (da6b701): src/key_store.rs (the same engine, byte for byte) and src/key_store/vault.rs (Android's Keystore `Vault`, with `supported_flags`, `get`, `put` and `delete`)
  - libhardline-core 0.1.0 (cf596d5): src/vault.rs (437 lines) and its re-exports in src/lib.rs; libhardline-files uses `NoiseSecret` and `check_name`
  - libmorph 0.11.0: tests/secure_store.rs, which checks that libmobile's and libdevice's `ENGINE_SOURCE` are equal
  - flankr apps/companion/src/keys.rs (5d9f7c5): `NoiseStatic` (`KIND = "flankr.noise.x25519.v1"`), `MorphVault`, `MorphBlobStore` and their error maps, which the adapter generalizes
related:
  - ~/src/libmorph/docs/design/20261205_02_DESKTOP_KEYCHAIN_PLAN.md (Draft; amended to take its keys through this crate)
  - ~/src/libmorph/docs/design/20261022_06_KEY_STORE_PLAN.md (the engine's origin)
  - ~/src/flankr/docs/design/20261119_02_LIBHARDLINE_EXTRACTION_PLAN.md (the vault traits' origin, and the extraction this one follows)
---

# Extracting libkeychain

## 1. Why

The same key-store code is kept three times today:

- **libdevice and libmobile** each carry `src/key_store.rs`, the engine
  that seals a key of a kind into a platform store and lends it for one
  call. The two files are identical, and libmorph has a test that fails
  if they differ.
- **libhardline-core** carries `src/vault.rs`, the object-safe traits a
  handshake takes keys through (`KeyVault`, `BlobStore`, `NoiseKey`),
  in the engine's lend-for-one-call shape but its own copy, so that
  libhardline need not depend on libmorph.
- **Each app** that uses both writes an adapter between them, as flankr's
  `MorphVault`.

A command-line program (libhardline alone) and a mobile or desktop app
(libmorph, over libdevice and libmobile) both need the Keychain. This
plan moves the shared code into one public crate that all of them depend
on, so a program builds one copy of it, and each library turns its part
on with a feature.

## 2. What goes where

| Today | In libkeychain | Stays |
| --- | --- | --- |
| libhardline-core `vault.rs` | `vault`: the traits, `VaultError`, `check_name`, `MAX_NAME_LEN`, `with_key`, `NoiseSecret`, `MemoryVault` | libhardline-core re-exports them at the same paths |
| libdevice and libmobile `key_store.rs` (identical) | `engine`: `SecretKey`, `SealToken`, the flags, `MAX_NAME_LEN`, `MAX_ENVELOPE_LEN`, `KeyStoreError`, `generate`, `public`, `with_key`, `delete`, `ENGINE_SOURCE`, generic over `Backend` | each re-exports them, and keeps its own `Vault` and its `&Vault` functions as wrappers |
| libdevice `secure_store::keychain` and `key_store::vault`'s Keychain half | `macos` (feature `macos-keychain`): the raw generic-password calls, `KeychainBackend`, `KeychainBlobs` | libdevice's `Vault` and `SecureStore` use them |
| libdevice's test vault | `memory` (feature `memory`): `MemoryBackend`, with `set_device_locked` | libdevice's `Vault::memory()` uses it |
| libmobile `key_store::vault` (Android Keystore) | nothing | libmobile, implementing `Backend` |
| flankr's `MorphVault`, `NoiseStatic` | `adapter`: `NoiseKind`, `X25519<K>`, `EngineVault<K, B>`, `vault_error` | flankr drops its own in a later change |

## 3. Decisions

1. **One crate, `libkeychain`,** edition 2024, MIT OR Apache-2.0, version
   0.1.0, at `github.com/flankrapp/libkeychain` (public). Features:
   - none by default: `vault`, `engine` and `adapter` only, with
     `zeroize`, `curve25519-dalek` and `getrandom`;
   - `macos-keychain`: the `macos` module, with `security-framework` 3
     and `log`; it builds on every host and is empty off macOS;
   - `memory`: `MemoryBackend`, for tests and scripted runs.
2. **The backend trait,** the engine's whole view of a platform store,
   taken from what both `Vault`s already have:

   ```rust
   /// A platform key store: named items of [flags][sealed envelope].
   pub trait Backend: Send + Sync {
       /// The flags this store enforces (FLAG_DEVICE_UNLOCK_REQUIRED, …).
       fn supported_flags(&self) -> u8;
       fn get(&self, name: &str) -> Result<Option<(u8, Zeroizing<Vec<u8>>)>, KeyStoreError>;
       fn put(&self, name: &str, flags: u8, envelope: &[u8]) -> Result<(), KeyStoreError>;
       fn delete(&self, name: &str) -> Result<bool, KeyStoreError>;
   }
   ```

   The engine's functions take `&B where B: Backend + ?Sized`, and keep
   its one process-wide lock, its envelope format (the kind, then the
   sealed bytes) and its migration rule (`accepts` an older kind, rewrite
   as `KIND`) unchanged. With one copy of the engine there is one lock
   where there were two.
3. **The macOS stores keep their stored layout,** so items already in the
   login Keychain read unchanged: `KeychainBackend::named(namespace)` is
   service `<namespace>.keys`, account the key's name, data
   `[flags][envelope]`, enforcing no flags; `KeychainBlobs::new(service)`
   is service `<service>`, account the blob's name, data the bytes. Their
   errors and the `errSecInteractionNotAllowed` note move with them.
4. **The adapter** turns any backend into a `KeyVault`:

   ```rust
   /// The kind an app stores its Noise keys under.
   pub trait NoiseKind: Send + Sync + 'static { const KIND: &'static str; }

   /// An X25519 key of kind K: 32 bytes, boxed, zeroized on drop, sealed
   /// as its bytes (the layout flankr's keys already have).
   pub struct X25519<K: NoiseKind>(/* … */);

   pub struct EngineVault<K: NoiseKind, B: Backend> { /* backend, flags */ }
   impl<K: NoiseKind, B: Backend> EngineVault<K, B> {
       pub fn new(backend: B) -> Self;                 // flags 0
       pub fn with_flags(backend: B, flags: u8) -> Self;
       pub fn backend(&self) -> &B;
   }
   impl<K: NoiseKind, B: Backend + 'static> KeyVault for EngineVault<K, B> { … }

   /// KeyStoreError as VaultError, one for one; others as Platform.
   pub fn vault_error(e: KeyStoreError) -> VaultError;
   ```

   and `KeychainBlobs` implements `BlobStore` directly. A command-line
   program uses `EngineVault::<MyKind, _>::new(KeychainBackend::named("my.app")?)`
   and `KeychainBlobs::new("my.app")`; an app gets the same types over
   libmorph's store (libmorph's plan).
5. **History.** libdevice's three files are brought in with their history
   by `git filter-repo` (libdevice is public), renamed to `src/engine.rs`,
   `src/macos.rs` and `src/memory.rs`, then generalized in logical
   commits. libhardline's `vault.rs` is copied without history, from
   cf596d5, with that rev named in its commit, so no message from the
   private repository is published.
6. **Users move with their APIs unchanged, at patch bumps,** each in its
   own repository under its own rules, with a `CHANGES.md` entry naming
   this plan:
   - **libdevice 0.1.5:** `key_store` and `secure_store` re-export the
     engine and the errors, `Vault` holds a `KeychainBackend` or a
     `MemoryBackend` and implements `Backend`, its `&Vault` functions
     call the engine, and `ENGINE_SOURCE` is libkeychain's. Its
     `secure-store` feature enables `libkeychain/macos-keychain`, and
     `test-vault` enables `libkeychain/memory`.
   - **libmobile 0.5.6:** the Android implementation stays here. libmobile
     depends on libkeychain with no features (the traits and the engine,
     no macOS code), its `key_store` re-exports the engine, and its
     Android Keystore `Vault` implements libkeychain's `Backend`;
     `ENGINE_SOURCE` is libkeychain's.
   - **libhardline-core 0.1.1:** `vault` re-exports libkeychain's `vault`
     at the same paths; a new feature `keychain` re-exports
     `libkeychain::{adapter, macos}` (enabling `macos-keychain`), for
     command-line programs. The facade passes the feature through.
7. **One copy built.** libdevice, libmobile and libhardline pin the same
   libkeychain rev. If two of them ever pinned different revs, a program
   joining them would fail to compile where a `dyn KeyVault` or a
   `KeyStoreError` crosses between them, which is the check. Each user's
   `VERSIONS.md` entry names the libkeychain rev it moved to.

## 4. Steps

1. **The crate.** `Cargo.toml` with decision 1's features, an empty
   `src/lib.rs` with its documentation, and the GitHub repository
   created public with this project's first commits pushed.
   **Done when:** `cargo test --all-features` passes and the repository
   is reachable without credentials (`git ls-remote` over HTTPS with no
   login).
2. **The engine and the macOS stores, with libdevice's history.**
   Decisions 2, 3 and 5. **Done when:** libdevice's engine tests pass
   against `MemoryBackend`, and its ignored Keychain tests pass from a
   logged-in Terminal against `KeychainBackend` and `KeychainBlobs`.
3. **The vault traits.** Copied from libhardline-core at cf596d5
   (decision 5). **Done when:** libhardline-core's vault tests pass here
   unchanged.
4. **The adapter.** Decision 4. **Done when:**
   - a key made through `EngineVault<K, MemoryBackend>` is read back by
     the engine's `with_key::<X25519<K>>`, and its Diffie-Hellman with a
     fixed peer equals `NoiseSecret`'s for the same 32 bytes;
   - an envelope made by flankr's `NoiseStatic` (a fixture made with
     flankr's code at 5d9f7c5) reads through `EngineVault` with
     `KIND = "flankr.noise.x25519.v1"`.
5. **libkeychain 0.1.0.** The `VERSIONS.md` entry and tag `v0.1.0`.
   **Done when:** the tag is pushed and a crate outside the repository
   builds against it by git rev without credentials.
6. **libdevice 0.1.5.** Decision 6. **Done when:** libdevice's tests pass
   unchanged, an item written to the login Keychain by 0.1.4 reads with
   0.1.5, and libmorph's `ENGINE_SOURCE` test passes.
7. **libmobile 0.5.6.** Decision 6. **Done when:** libmobile's tests pass
   unchanged, and an app on it reads on the S23 a key stored before.
8. **libhardline-core 0.1.1.** Decision 6. **Done when:** every
   libhardline test passes unchanged, and a libhardline example run with
   `keychain` stores its key in the login Keychain and reconnects with
   it after a restart.

## Amendment — 2026-12-05 19:13 EST: approved by the owner

The owner approved this plan on 2026-12-05 ("approve the libkeychain
extraction plan"). It stays `Draft` until its first implementing commit,
which sets `In implementation` and makes it immutable (Rule 1.5). Nothing
else in it changes.

## Amendment — 2026-12-05 19:14 EST: implementation started, and this document is now immutable

The owner, 2026-12-05: "yes, start it in a subagent". Implementation
starts with step 1, on the branch `extract`. From now on this document
changes only by amendments, on the owner's explicit instruction (Rule
1.5).

## Amendment — 2026-12-05 20:07 EST: libhardline at 0.2.0, with StaticKey for named key types

The owner, 2026-12-05, of the options below: "option A, continue the
libhardline migration".

This replaces decision 6's "libhardline-core 0.1.1" item and step 8's
heading and **Done when**. Decisions 1 to 5 and 7, and steps 1 to 7,
stand.

1. **Why.** libhardline-core has two blanket implementations of its
   `StaticKey`: one for every `NoiseKey` that is `Send + Sync +
   'static`, and one for `Arc<K>` of any `StaticKey`. They coexist only
   while `NoiseKey` is libhardline-core's own trait. Re-exported from
   libkeychain it is a foreign trait, and the compiler refuses the pair
   (E0119: libkeychain could implement `NoiseKey` for `Arc<_>`).
   Narrowing the second to `Arc<dyn StaticKey>` was tried and is
   refused the same way.
2. **The change.** The blanket implementation over `NoiseKey` is
   replaced by `StaticKey` implementations for libhardline's three key
   types, `NoiseSecret`, `StaticKeypair` and `VaultStaticKey`; the
   implementation for `Arc<K>` stays. A key type from outside libhardline
   that implements `NoiseKey` is no longer a `StaticKey` by itself: it is
   wrapped in a `VaultStaticKey` or implements `StaticKey` directly.
   libkeychain's `X25519<K>`, the key the engine unseals, is therefore
   never a `StaticKey`. The closure-lending of keys (`with_secret`,
   `with_key`) is unchanged. flankr at 0de7199 builds unchanged against
   it, checked with a `[patch]` in a copy.
3. **Versions.** Removing a public blanket implementation is not
   strictly additive (Critical Rule 5.4), so libhardline-core releases
   **0.2.0**, and under Rule 5.5 so do the crates that expose its types:
   libhardline-server, libhardline-files, libhardline-tokio,
   libhardline-async and libhardline. libhardline-proto,
   libhardline-vpn and libhardline-jsonrpc stay at 0.1.0. This also
   leaves unused the `libhardline-*-v0.1.1` tag names pushed and
   withdrawn on 2026-11-19.
4. **Step 8 becomes "libhardline 0.2.0".** **Done when:** every
   libhardline test passes, the vault module's tests now passing in
   libkeychain where they moved unchanged; flankr builds unchanged
   against it; and a libhardline example run with `keychain` stores its
   key in the login Keychain and reconnects with it after a restart.
   Moving flankr onto libhardline 0.2.0 is not part of this plan.
