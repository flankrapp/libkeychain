# Versions

Each version change of libkeychain, oldest first, under Critical Rule 5.

## 0.1.0 — 2026-12-05 (tag `v0.1.0`)

The first release: the key-store code of libdevice 0.1.4, libmobile 0.5.5
and libhardline-core 0.1.0 as one crate
(`docs/design/20261205_01_LIBKEYCHAIN_EXTRACTION_PLAN.md`). libdevice,
libmobile and libhardline-core move to it together, each pinning this
rev, so that a program builds one copy.

- **Always built:**
  - the module `vault`: `KeyVault`, `BlobStore`, `NoiseKey`, `VaultError`,
    `check_name`, `MAX_NAME_LEN`, `with_key`, `NoiseSecret` and
    `MemoryVault`, as libhardline-core 0.1.0 has them;
  - the module `engine`: the `Backend` trait (`supported_flags`, `get`,
    `put`, `delete`); `generate`, `public`, `with_key` and `delete` over
    any `Backend`; `SecretKey`, `SealToken`, `KeyStoreError`,
    `FLAG_DEVICE_UNLOCK_REQUIRED`, `FLAG_APP_UNLOCK_REQUIRED`,
    `MAX_NAME_LEN`, `MAX_ENVELOPE_LEN` and `ENGINE_SOURCE`, with
    libdevice's and libmobile's envelope format and migration rule;
  - the module `adapter`: `NoiseKind`, `X25519<K>`, `EngineVault<K, B>`
    (`new`, `with_flags`, `backend`, and `KeyVault`) and `vault_error`;
  - dependencies `zeroize` 1.8, `log` 0.4, `curve25519-dalek` 4.1.3 and
    `getrandom` 0.2.
- **Feature `macos-keychain`:** the module `macos`, on macOS
  `KeychainBackend::named(namespace)` (a `Backend`, service
  `<namespace>.keys`, data `[flags][envelope]`) and
  `KeychainBlobs::new(service)` (a `BlobStore`, service `<service>`), in
  libdevice's stored layouts; on macOS the dependency
  `security-framework` 3. Empty on other hosts.
- **Feature `memory`:** the module `memory`, `MemoryBackend` (`new`,
  `set_device_locked`, and `Backend`).

## 0.1.1 — 2026-12-05 (tag `v0.1.1`)

- **Changed, feature `macos-keychain`:** a Keychain call that fails with
  `errSecInteractionNotAllowed` (-25308) in a program not signed with a
  developer identity gives a `Platform` error whose text ends with the
  command that unlocks the login Keychain for the session,
  `security unlock-keychain ~/Library/Keychains/login.keychain-db`. Only
  the text changes; the variant, the stored layouts and every other error
  are as in 0.1.0.
