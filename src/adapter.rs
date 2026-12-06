//! **The adapter**: any engine [`Backend`] as a [`KeyVault`].
//!
//! An app names the kind its Noise keys are sealed as with a
//! [`NoiseKind`]; [`EngineVault`] then keeps [`X25519`] keys of that kind
//! in the backend, through the engine, and lends them to a handshake as
//! [`NoiseKey`]s. An [`X25519`] is sealed as its 32 bytes, the layout
//! flankr's keys already have, so a key it stored reads unchanged:
//!
//! ```
//! use libkeychain::adapter::{EngineVault, NoiseKind};
//! use libkeychain::vault::{KeyVault, with_key};
//! # #[cfg(feature = "memory")] {
//! use libkeychain::memory::MemoryBackend;
//!
//! struct MyKind;
//! impl NoiseKind for MyKind {
//!     const KIND: &'static str = "my.app.noise.x25519.v1";
//! }
//!
//! let vault = EngineVault::<MyKind, _>::new(MemoryBackend::new());
//! let public = vault.generate("noise.static").unwrap();
//! assert_eq!(with_key(&vault, "noise.static", |key| key.public()), Ok(public));
//! # }
//! ```
//!
//! On macOS, a command-line program uses
//! `EngineVault::<MyKind, _>::new(KeychainBackend::named("my.app")?)` and
//! `KeychainBlobs::new("my.app")` (feature `macos-keychain`).

use std::fmt;
use std::marker::PhantomData;

use curve25519_dalek::montgomery::MontgomeryPoint;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::engine::{self, Backend, KeyStoreError, SealToken, SecretKey};
use crate::vault::{KeyVault, NoiseKey, VaultError};

/// The kind an app stores its Noise keys under, e.g.
/// `"flankr.noise.x25519.v1"`: 1 to 255 bytes.
pub trait NoiseKind: Send + Sync + 'static {
    const KIND: &'static str;
}

/// An X25519 key of kind `K`: 32 bytes behind a heap pointer, so moves
/// leave no copies, cleared on drop. Sealed as its 32 bytes.
pub struct X25519<K: NoiseKind>(Box<[u8; 32]>, PhantomData<fn() -> K>);

impl<K: NoiseKind> Drop for X25519<K> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<K: NoiseKind> ZeroizeOnDrop for X25519<K> {}

impl<K: NoiseKind> fmt::Debug for X25519<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("X25519")
            .field(&K::KIND)
            .field(&"<redacted>")
            .finish()
    }
}

impl<K: NoiseKind> SecretKey for X25519<K> {
    type Public = [u8; 32];
    const KIND: &'static str = K::KIND;

    fn generate(_: &SealToken) -> Self {
        let mut key = Box::new([0u8; 32]);
        getrandom::getrandom(&mut key[..]).expect("the OS random source");
        Self(key, PhantomData)
    }

    fn seal(&self, _: &SealToken) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_vec())
    }

    fn unseal(_kind: &str, bytes: &[u8], _: &SealToken) -> Result<Self, String> {
        if bytes.len() != 32 {
            return Err(format!("a Noise key is 32 bytes, not {}", bytes.len()));
        }
        let mut key = Box::new([0u8; 32]);
        key.copy_from_slice(bytes);
        Ok(Self(key, PhantomData))
    }

    fn public(&self) -> [u8; 32] {
        MontgomeryPoint::mul_base_clamped(*self.0).to_bytes()
    }
}

impl<K: NoiseKind> NoiseKey for X25519<K> {
    fn public(&self) -> [u8; 32] {
        SecretKey::public(self)
    }

    fn dh(&self, peer: &[u8; 32]) -> Option<[u8; 32]> {
        let shared = MontgomeryPoint(*peer).mul_clamped(*self.0).to_bytes();
        (shared != [0u8; 32]).then_some(shared)
    }
}

/// A [`Backend`] as a [`KeyVault`] of [`X25519`] keys of kind `K`. New keys
/// are stored with the flags it was made with (none for [`new`](Self::new)).
pub struct EngineVault<K: NoiseKind, B: Backend> {
    backend: B,
    flags: u8,
    kind: PhantomData<fn() -> K>,
}

impl<K: NoiseKind, B: Backend> EngineVault<K, B> {
    /// Keys in `backend`, stored with no flags.
    pub fn new(backend: B) -> Self {
        Self::with_flags(backend, 0)
    }

    /// Keys in `backend`, stored with `flags`
    /// ([`FLAG_DEVICE_UNLOCK_REQUIRED`](engine::FLAG_DEVICE_UNLOCK_REQUIRED),
    /// …). Flags the backend does not enforce are refused when a key is
    /// generated, as [`VaultError::UnsupportedFlags`].
    pub fn with_flags(backend: B, flags: u8) -> Self {
        Self {
            backend,
            flags,
            kind: PhantomData,
        }
    }

    /// The backend, for the engine's own calls.
    pub fn backend(&self) -> &B {
        &self.backend
    }
}

impl<K: NoiseKind, B: Backend + Clone> Clone for EngineVault<K, B> {
    fn clone(&self) -> Self {
        Self::with_flags(self.backend.clone(), self.flags)
    }
}

impl<K: NoiseKind, B: Backend + fmt::Debug> fmt::Debug for EngineVault<K, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineVault")
            .field("kind", &K::KIND)
            .field("backend", &self.backend)
            .field("flags", &self.flags)
            .finish()
    }
}

impl<K: NoiseKind, B: Backend + 'static> KeyVault for EngineVault<K, B> {
    fn generate(&self, name: &str) -> Result<[u8; 32], VaultError> {
        engine::generate::<X25519<K>>(&self.backend, name, self.flags).map_err(vault_error)
    }

    fn public(&self, name: &str) -> Result<[u8; 32], VaultError> {
        engine::public::<X25519<K>>(&self.backend, name).map_err(vault_error)
    }

    fn with_secret(&self, name: &str, f: &mut dyn FnMut(&dyn NoiseKey)) -> Result<(), VaultError> {
        engine::with_key::<X25519<K>, _>(&self.backend, name, |key| f(key)).map_err(vault_error)
    }

    fn delete(&self, name: &str) -> Result<bool, VaultError> {
        engine::delete(&self.backend, name).map_err(vault_error)
    }
}

/// A [`KeyStoreError`] as a [`VaultError`], one variant for one.
pub fn vault_error(e: KeyStoreError) -> VaultError {
    match e {
        KeyStoreError::InvalidName => VaultError::InvalidName,
        KeyStoreError::NotFound => VaultError::NotFound,
        KeyStoreError::WrongKind(kind) => VaultError::WrongKind(kind),
        KeyStoreError::Corrupt(detail) => VaultError::Corrupt(detail),
        KeyStoreError::DeviceLocked => VaultError::DeviceLocked,
        KeyStoreError::Locked => VaultError::Locked,
        KeyStoreError::UnsupportedFlags(flags) => VaultError::UnsupportedFlags(flags),
        KeyStoreError::Platform(detail) => VaultError::Platform(detail),
    }
}

#[cfg(all(test, feature = "memory"))]
mod tests {
    use super::*;
    use crate::engine::{FLAG_APP_UNLOCK_REQUIRED, FLAG_DEVICE_UNLOCK_REQUIRED};
    use crate::memory::MemoryBackend;
    use crate::vault::{NoiseSecret, with_key};

    struct TestKind;
    impl NoiseKind for TestKind {
        const KIND: &'static str = "libkeychain.test.x25519.v1";
    }

    struct OtherKind;
    impl NoiseKind for OtherKind {
        const KIND: &'static str = "libkeychain.other.x25519.v1";
    }

    type Key = X25519<TestKind>;

    /// A fixed peer: the public key of 32 bytes of 0x42.
    fn peer() -> [u8; 32] {
        NoiseSecret::from_slice(&[0x42; 32]).unwrap().public()
    }

    #[test]
    fn a_key_made_through_the_vault_is_the_engines_and_agrees_with_noise_secret() {
        let vault = EngineVault::<TestKind, _>::new(MemoryBackend::new());
        let public = vault.generate("noise.static").unwrap();

        // The engine reads it back as an X25519 of the same kind.
        let (engine_public, bytes) =
            engine::with_key::<Key, _>(vault.backend(), "noise.static", |key| {
                (SecretKey::public(key), Zeroizing::new(*key.0))
            })
            .unwrap();
        assert_eq!(engine_public, public);

        // NoiseSecret of the same 32 bytes: the same public key and DH.
        let same = NoiseSecret::from_slice(&bytes[..]).unwrap();
        assert_eq!(same.public(), public);
        let ours = with_key(&vault, "noise.static", |key| key.dh(&peer())).unwrap();
        assert!(ours.is_some());
        assert_eq!(ours, same.dh(&peer()));
    }

    #[test]
    fn the_vault_generates_lends_and_deletes() {
        let vault = EngineVault::<TestKind, _>::new(MemoryBackend::new());
        assert_eq!(vault.public("k"), Err(VaultError::NotFound));
        assert_eq!(with_key(&vault, "k", |_| ()), Err(VaultError::NotFound));
        assert_eq!(vault.generate(".hidden"), Err(VaultError::InvalidName));

        let first = vault.generate("k").unwrap();
        assert_eq!(vault.public("k"), Ok(first));
        let second = vault.generate("k").unwrap();
        assert_ne!(first, second);

        // The lender may call the vault from inside the closure.
        let inner = with_key(&vault, "k", |_| vault.public("k"));
        assert_eq!(inner, Ok(Ok(second)));

        assert_eq!(vault.delete("k"), Ok(true));
        assert_eq!(vault.delete("k"), Ok(false));
        assert_eq!(vault.public("k"), Err(VaultError::NotFound));
    }

    #[test]
    fn a_dyn_key_vault_over_a_shared_backend() {
        let backend = MemoryBackend::new();
        let vault: Box<dyn KeyVault> = Box::new(EngineVault::<TestKind, _>::new(backend.clone()));
        let public = vault.generate("k").unwrap();
        assert_eq!(engine::public::<Key>(&backend, "k"), Ok(public));
        assert_eq!(with_key(&*vault, "k", |key| key.public()), Ok(public));
        // A low-order peer gives no shared secret.
        assert_eq!(with_key(&*vault, "k", |key| key.dh(&[0; 32])), Ok(None));
    }

    #[test]
    fn kinds_and_flags() {
        let backend = MemoryBackend::new();
        let vault = EngineVault::<TestKind, _>::new(backend.clone());
        vault.generate("k").unwrap();
        let other = EngineVault::<OtherKind, _>::new(backend.clone());
        assert_eq!(
            other.public("k"),
            Err(VaultError::WrongKind(TestKind::KIND.into()))
        );

        let locked =
            EngineVault::<TestKind, _>::with_flags(backend.clone(), FLAG_DEVICE_UNLOCK_REQUIRED);
        locked.generate("locked").unwrap();
        backend.set_device_locked(true);
        assert_eq!(locked.public("locked"), Err(VaultError::DeviceLocked));
        assert!(vault.public("k").is_ok());
        backend.set_device_locked(false);
        assert!(locked.public("locked").is_ok());

        let app = EngineVault::<TestKind, _>::with_flags(backend, FLAG_APP_UNLOCK_REQUIRED);
        assert_eq!(
            app.generate("app"),
            Err(VaultError::UnsupportedFlags(FLAG_APP_UNLOCK_REQUIRED))
        );
    }

    #[test]
    fn a_short_key_is_corrupt_and_debug_is_redacted() {
        let backend = MemoryBackend::new();
        let mut envelope = vec![TestKind::KIND.len() as u8];
        envelope.extend_from_slice(TestKind::KIND.as_bytes());
        envelope.extend_from_slice(&[7; 31]);
        backend.put("short", 0, &envelope).unwrap();
        let vault = EngineVault::<TestKind, _>::new(backend);
        assert_eq!(
            vault.public("short"),
            Err(VaultError::Corrupt(
                "a Noise key is 32 bytes, not 31".into()
            ))
        );

        vault.generate("k").unwrap();
        let debug = engine::with_key::<Key, _>(vault.backend(), "k", |key| format!("{key:?}"));
        assert_eq!(
            debug,
            Ok("X25519(\"libkeychain.test.x25519.v1\", \"<redacted>\")".into())
        );
    }

    #[test]
    fn key_store_errors_map_one_for_one() {
        let cases = [
            (KeyStoreError::InvalidName, VaultError::InvalidName),
            (KeyStoreError::NotFound, VaultError::NotFound),
            (
                KeyStoreError::WrongKind("k".into()),
                VaultError::WrongKind("k".into()),
            ),
            (
                KeyStoreError::Corrupt("x".into()),
                VaultError::Corrupt("x".into()),
            ),
            (KeyStoreError::DeviceLocked, VaultError::DeviceLocked),
            (KeyStoreError::Locked, VaultError::Locked),
            (
                KeyStoreError::UnsupportedFlags(4),
                VaultError::UnsupportedFlags(4),
            ),
            (
                KeyStoreError::Platform("p".into()),
                VaultError::Platform("p".into()),
            ),
        ];
        for (from, to) in cases {
            assert_eq!(vault_error(from), to);
        }
    }
}
