//! The one copy of the key-store code shared by libdevice, libmobile and
//! libhardline.
//!
//! * [`vault`]: the object-safe key-vault traits a key's user takes
//!   ([`KeyVault`](vault::KeyVault), [`BlobStore`](vault::BlobStore),
//!   [`NoiseKey`](vault::NoiseKey)), with
//!   [`NoiseSecret`](vault::NoiseSecret) and
//!   [`MemoryVault`](vault::MemoryVault).
//! * [`engine`]: the key-store engine, which seals a key of a kind
//!   ([`SecretKey`](engine::SecretKey)) into a platform store and lends it
//!   for one call ([`generate`](engine::generate),
//!   [`public`](engine::public), [`with_key`](engine::with_key),
//!   [`delete`](engine::delete)), generic over the
//!   [`Backend`](engine::Backend) trait a platform store implements.
//! * [`adapter`]: any engine backend as a `KeyVault`
//!   ([`EngineVault`](adapter::EngineVault)), with X25519 keys of an app's
//!   kind ([`X25519`](adapter::X25519), [`NoiseKind`](adapter::NoiseKind)).
//! * `macos` (feature `macos-keychain`): the login Keychain, as a backend
//!   (`KeychainBackend`) and as a `BlobStore` (`KeychainBlobs`). It builds
//!   on every host and is empty off macOS.
//! * `memory` (feature `memory`): `MemoryBackend`, in memory with a
//!   simulated device lock, for tests and scripted runs.
//!
//! Android's Keystore backend stays in libmobile, which implements
//! `Backend`. Every user pins the same libkeychain rev, so a program builds
//! one copy of this code, and one engine lock, however many of these
//! libraries it uses.

pub mod adapter;
pub mod engine;
#[cfg(feature = "macos-keychain")]
pub mod macos;
#[cfg(feature = "memory")]
pub mod memory;
pub mod vault;
