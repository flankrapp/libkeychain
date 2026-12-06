## 2026-12-05 19:14 EST — Extract libkeychain from libdevice, libmobile and libhardline

Plan: `docs/design/20261205_01_LIBKEYCHAIN_EXTRACTION_PLAN.md`, approved by
the owner. One crate takes the vault traits from libhardline-core, the
key-store engine that libdevice and libmobile each carry a copy of (made
generic over a `Backend` trait), the macOS login-Keychain stores from
libdevice, and an adapter giving any backend as a `KeyVault`. libdevice
0.1.5, libmobile 0.5.6 and libhardline-core 0.1.1 then move onto one
pinned rev with their APIs unchanged; Android's Keystore stays in
libmobile. Work is on the branch `extract`.

## 2026-12-05 19:25 EST — libkeychain: departures in steps 1 to 4

Plan: `docs/design/20261205_01_LIBKEYCHAIN_EXTRACTION_PLAN.md`. Small
departures made to carry out steps 1 to 4, each accepted by the lead:

1. Step 1, decision 1: `log` is an ordinary dependency, not only under
   `macos-keychain`, because the engine logs a failed migration rewrite.
2. Step 1: `zeroize` has its `derive` feature, which the engine's tests
   use.
3. Step 1: `publish = false`; publishing to crates.io is outside the
   plan.
4. Step 2, decision 5: the filter renamed libdevice's `key_store.rs` to
   `src/engine.rs`, `key_store/vault.rs` to `src/macos.rs` and
   `secure_store.rs` to `src/macos_blobs.rs`, because the last two each
   held a Keychain part and an in-memory part. The split into
   `macos.rs` and `memory.rs` followed in its own commits, and
   `macos_blobs.rs` was removed: `SecureStore` stays in libdevice.
5. Step 2, decision 2: the engine's functions take
   `&(impl Backend + ?Sized)` rather than a named `B`, so callers keep
   libdevice's turbofish (`generate::<K>`, `with_key::<K, _>`).
6. Step 2, decision 2: `Backend::get` carries
   `#[allow(clippy::type_complexity)]` to keep the plan's signature,
   rather than adding a public type alias.
7. Step 2: the engine's documentation no longer says it is the same
   file in libmobile and libdevice; it is now the one copy.
8. Step 2: the Keychain tests use services `libkeychain.test.keys` and
   `libkeychain.test`, not libdevice's, and a test that runs without the
   Keychain checks names first.
9. Step 3: the `with_key` `compile_fail` doctest in `vault.rs` names
   `libkeychain::vault` in place of `libhardline_core::vault`; nothing
   else in the file changed from libhardline cf596d5.
10. Step 4, decision 4: `KeychainBlobs` implements `BlobStore` in place
    of its own `get`, `put` and `delete`, which steps 2 and 3 had given
    it with `KeyStoreError`.
11. Step 4, decision 4: `vault_error` has no "others as `Platform`" arm.
    Inside the crate the match is exhaustive and every variant maps one
    for one, so a new `KeyStoreError` variant must be mapped to build.
12. Step 4: `X25519::generate` panics if the OS random source fails, as
    flankr's `NoiseStatic` does, because `SecretKey::generate` cannot
    return an error.
13. Step 5, Critical Rule 5.1 and 5.3: `version = "0.1.0"` was set in
    step 1, because the crate needed a manifest, before any of its code.
    The tag `v0.1.0` marks the commit that adds the `VERSIONS.md` entry,
    the first with both the code and the entry, not step 1's commit.

For step 7: the engine's `check_name` stays private to the crate, and
libmobile's `Vault::named` checks its namespace with
`libkeychain::vault::check_name`.

## 2026-12-05 19:40 EST — The unlock command in Keychain errors from unsigned programs

Not part of a plan: a small addition to the `macos` module asked for by
the owner on 2026-12-05 ("can we print the unlock command on unsigned
binaries (currently all of them)?"). When a Keychain call fails with
`errSecInteractionNotAllowed` (-25308), as it does from an ssh session
whose login Keychain is locked, and the running program is not signed
with a developer identity (checked with `SecCodeCopySelf` and
`SecCodeCheckValidity` against the requirement
`anchor apple generic and certificate leaf[subject.OU] exists`), the
error's text ends with the command that unlocks the login Keychain for
that session, `security unlock-keychain
~/Library/Keychains/login.keychain-db`, and says that a program started
from the desktop session needs none. The stored layouts and every other
error are unchanged. Released as libkeychain 0.1.1, which libdevice 0.1.5
and libmobile 0.5.6 pin in place of 0.1.0 before either is released.

## 2026-12-05 20:12 EST — A note on when the extraction plan's status changed

Plan: `docs/design/20261205_01_LIBKEYCHAIN_EXTRACTION_PLAN.md`. Its
status change to `In implementation` and the amendment making it
immutable were committed on their own, in 6d87726 (with the README row
and the first CHANGES.md entry), not in the first commit implementing
step 1 (fe076a0), as Critical Rule 3.2 asks. Both commits are pushed and
stay as they are; this records the departure.
