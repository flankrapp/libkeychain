//! **The macOS login Keychain** (feature `macos-keychain`): one generic
//! password per item, through `security-framework`. It builds on every
//! host and is empty off macOS.
//!
//! * [`KeychainBackend::named`]`(namespace)`: the engine's [`Backend`],
//!   service `<namespace>.keys`, account the key's name, data
//!   `[flags][envelope]`. It enforces no flags: per-item lock state needs
//!   the data-protection Keychain, which an unsigned binary cannot use, so
//!   `FLAG_DEVICE_UNLOCK_REQUIRED` is refused rather than accepted without
//!   being enforced.
//! * [`KeychainBlobs::new`]`(service)`: a [`BlobStore`] of small named
//!   blobs, service `<service>`, account the blob's name, data the bytes.
//!
//! These are the layouts libdevice's `key_store::Vault::named` and
//! `SecureStore::keychain` wrote, so items stored by them read unchanged.
//!
//! A cargo-built binary is ad-hoc signed with a new hash on each build, so
//! after a rebuild macOS asks once to allow access. From a session that
//! cannot show that prompt (ssh, an agent's shell) writes fail with
//! `errSecInteractionNotAllowed` (-25308), reported as
//! [`KeyStoreError::Platform`] or [`VaultError::Platform`].
//!
//! [`Backend`]: crate::engine::Backend
//! [`KeyStoreError::Platform`]: crate::engine::KeyStoreError::Platform
//! [`BlobStore`]: crate::vault::BlobStore
//! [`VaultError::Platform`]: crate::vault::VaultError::Platform

#[cfg(target_os = "macos")]
pub use imp::{KeychainBackend, KeychainBlobs};

#[cfg(target_os = "macos")]
mod imp {
    use std::fmt;
    use std::sync::Arc;

    use zeroize::Zeroizing;

    use super::keychain;
    use crate::engine::{Backend, KeyStoreError, check_name};
    use crate::vault::{self, BlobStore, VaultError};

    /// The login Keychain as a key-store [`Backend`]: service
    /// `<namespace>.keys`. A thin handle, cheap to clone, usable from any
    /// thread; not a security boundary.
    #[derive(Clone)]
    pub struct KeychainBackend {
        service: Arc<str>,
    }

    impl fmt::Debug for KeychainBackend {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_tuple("KeychainBackend")
                .field(&self.service)
                .finish()
        }
    }

    impl KeychainBackend {
        /// The namespace's store: Keychain service `<namespace>.keys`.
        /// Namespaces follow the key name rule.
        pub fn named(namespace: &str) -> Result<Self, KeyStoreError> {
            check_name(namespace)?;
            Ok(Self {
                service: format!("{namespace}.keys").into(),
            })
        }
    }

    impl Backend for KeychainBackend {
        fn supported_flags(&self) -> u8 {
            0
        }

        fn get(&self, name: &str) -> Result<Option<(u8, Zeroizing<Vec<u8>>)>, KeyStoreError> {
            let Some(data) = keychain::get(&self.service, name).map_err(KeyStoreError::Platform)?
            else {
                return Ok(None);
            };
            let data = Zeroizing::new(data);
            let (&flags, envelope) = data
                .split_first()
                .ok_or_else(|| KeyStoreError::Corrupt("empty item".into()))?;
            Ok(Some((flags, Zeroizing::new(envelope.to_vec()))))
        }

        fn put(&self, name: &str, flags: u8, envelope: &[u8]) -> Result<(), KeyStoreError> {
            let mut data = Zeroizing::new(Vec::with_capacity(1 + envelope.len()));
            data.push(flags);
            data.extend_from_slice(envelope);
            keychain::put(&self.service, name, &data).map_err(KeyStoreError::Platform)
        }

        fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
            keychain::delete(&self.service, name).map_err(KeyStoreError::Platform)
        }
    }

    /// Small named blobs in the login Keychain: service `<service>`,
    /// account the blob's name. Cheap to clone, usable from any thread.
    #[derive(Clone)]
    pub struct KeychainBlobs {
        service: Arc<str>,
    }

    impl fmt::Debug for KeychainBlobs {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_tuple("KeychainBlobs").field(&self.service).finish()
        }
    }

    impl KeychainBlobs {
        /// The blobs under Keychain service `service`.
        pub fn new(service: &str) -> Self {
            Self {
                service: service.into(),
            }
        }
    }

    /// Names are checked with [`check_name`](crate::vault::check_name); a
    /// Keychain failure is [`VaultError::Platform`].
    impl BlobStore for KeychainBlobs {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
            vault::check_name(name)?;
            keychain::get(&self.service, name).map_err(VaultError::Platform)
        }

        fn put(&self, name: &str, bytes: &[u8]) -> Result<(), VaultError> {
            vault::check_name(name)?;
            keychain::put(&self.service, name, bytes).map_err(VaultError::Platform)
        }

        fn delete(&self, name: &str) -> Result<bool, VaultError> {
            vault::check_name(name)?;
            keychain::delete(&self.service, name).map_err(VaultError::Platform)
        }
    }
}

/// The login Keychain through `security-framework`: generic passwords,
/// `service` and `account`.
#[cfg(target_os = "macos")]
mod keychain {
    use security_framework::passwords;

    /// `errSecItemNotFound`.
    const NOT_FOUND: i32 = -25300;

    /// `errSecInteractionNotAllowed`: the login Keychain is locked in this
    /// session and cannot ask to be unlocked (ssh, an agent's shell).
    const INTERACTION_NOT_ALLOWED: i32 = -25308;

    /// What to do about [`INTERACTION_NOT_ALLOWED`], told to a program that
    /// is not signed with a developer identity.
    pub(super) const UNLOCK_HINT: &str = "this session cannot unlock the \
        login Keychain: run `security unlock-keychain \
        ~/Library/Keychains/login.keychain-db` in it first, or start the \
        program from the desktop session";

    fn describe(error: security_framework::base::Error) -> String {
        let code = error.code();
        if code == INTERACTION_NOT_ALLOWED && !developer_signed() {
            format!("keychain: {error} ({code}); {UNLOCK_HINT}")
        } else {
            format!("keychain: {error} ({code})")
        }
    }

    /// Whether this program is signed with a developer identity (a
    /// certificate from Apple naming a team), not ad hoc or unsigned as a
    /// program built by cargo is.
    pub(super) fn developer_signed() -> bool {
        use security_framework::os::macos::code_signing::{Flags, SecCode, SecRequirement};
        let Ok(requirement) = "anchor apple generic and certificate leaf[subject.OU] exists"
            .parse::<SecRequirement>()
        else {
            return false;
        };
        SecCode::for_self(Flags::NONE)
            .and_then(|code| code.check_validity(Flags::NONE, &requirement))
            .is_ok()
    }

    pub(super) fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        match passwords::get_generic_password(service, account) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.code() == NOT_FOUND => Ok(None),
            Err(error) => Err(describe(error)),
        }
    }

    pub(super) fn put(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
        passwords::set_generic_password(service, account, value).map_err(describe)
    }

    pub(super) fn delete(service: &str, account: &str) -> Result<bool, String> {
        match passwords::delete_generic_password(service, account) {
            Ok(()) => Ok(true),
            Err(error) if error.code() == NOT_FOUND => Ok(false),
            Err(error) => Err(describe(error)),
        }
    }
}

/// The ignored tests write to the login Keychain (services
/// `libkeychain.test.keys` and `libkeychain.test`), so they run only when
/// asked, from a Terminal: `cargo test --all-features -- --ignored keychain`.
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::{KeychainBackend, KeychainBlobs, keychain};
    use crate::engine::{Backend, FLAG_DEVICE_UNLOCK_REQUIRED, KeyStoreError};
    use crate::vault::{BlobStore, VaultError};

    #[test]
    fn names_are_checked_before_the_keychain() {
        assert_eq!(
            KeychainBackend::named(".x").map(|_| ()),
            Err(KeyStoreError::InvalidName)
        );
        let blobs = KeychainBlobs::new("libkeychain.test");
        assert_eq!(blobs.get("a/b"), Err(VaultError::InvalidName));
        assert_eq!(blobs.put("", b""), Err(VaultError::InvalidName));
        assert_eq!(blobs.delete(".x"), Err(VaultError::InvalidName));
    }

    #[test]
    #[ignore = "uses the login Keychain"]
    fn keychain_backend_round_trip() {
        let backend = KeychainBackend::named("libkeychain.test").unwrap();
        let _ = backend.delete("k");
        assert_eq!(backend.get("k"), Ok(None));
        backend.put("k", 0, &[3, b'a', b'b', b'c', 9]).unwrap();
        let (flags, envelope) = backend.get("k").unwrap().unwrap();
        assert_eq!(
            (flags, envelope.as_slice()),
            (0, &[3, b'a', b'b', b'c', 9][..])
        );
        // The stored layout: service `<namespace>.keys`, `[flags][envelope]`.
        assert_eq!(
            keychain::get("libkeychain.test.keys", "k"),
            Ok(Some(vec![0, 3, b'a', b'b', b'c', 9]))
        );
        assert_eq!(backend.delete("k"), Ok(true));
        assert_eq!(backend.delete("k"), Ok(false));
        assert_eq!(backend.supported_flags() & FLAG_DEVICE_UNLOCK_REQUIRED, 0);
    }

    #[test]
    fn a_program_built_by_cargo_is_not_developer_signed() {
        assert!(!keychain::developer_signed());
    }

    #[test]
    #[ignore = "uses the login Keychain"]
    fn keychain_blobs_round_trip() {
        let blobs = KeychainBlobs::new("libkeychain.test");
        let _ = blobs.delete("k");
        assert_eq!(blobs.get("k"), Ok(None));
        blobs.put("k", &[1, 2, 3]).unwrap();
        assert_eq!(blobs.get("k"), Ok(Some(vec![1, 2, 3])));
        blobs.put("k", &[4]).unwrap();
        assert_eq!(blobs.get("k"), Ok(Some(vec![4])));
        // The stored layout: service `<service>`, the bytes as they are.
        assert_eq!(keychain::get("libkeychain.test", "k"), Ok(Some(vec![4])));
        assert_eq!(blobs.delete("k"), Ok(true));
        assert_eq!(blobs.delete("k"), Ok(false));
    }
}
