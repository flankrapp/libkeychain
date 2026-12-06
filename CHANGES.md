## 2026-12-05 19:14 EST — Extract libkeychain from libdevice, libmobile and libhardline

Plan: `docs/design/20261205_01_LIBKEYCHAIN_EXTRACTION_PLAN.md`, approved by
the owner. One crate takes the vault traits from libhardline-core, the
key-store engine that libdevice and libmobile each carry a copy of (made
generic over a `Backend` trait), the macOS login-Keychain stores from
libdevice, and an adapter giving any backend as a `KeyVault`. libdevice
0.1.5, libmobile 0.5.6 and libhardline-core 0.1.1 then move onto one
pinned rev with their APIs unchanged; Android's Keystore stays in
libmobile. Work is on the branch `extract`.
