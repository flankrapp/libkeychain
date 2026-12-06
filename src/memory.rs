//! **Memory backend** (feature `memory`): a key store in a map, for tests
//! and scripted runs, with a simulated device lock. It was libdevice's test
//! vault (`Vault::memory()`).
//!
//! ```
//! use libkeychain::engine::{Backend, FLAG_DEVICE_UNLOCK_REQUIRED};
//! use libkeychain::memory::MemoryBackend;
//!
//! let backend = MemoryBackend::new();
//! assert_eq!(backend.supported_flags(), FLAG_DEVICE_UNLOCK_REQUIRED);
//! ```

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use crate::engine::{Backend, FLAG_DEVICE_UNLOCK_REQUIRED, KeyStoreError};

/// A stored item: its flags and its sealed envelope.
type Stored = (u8, Zeroizing<Vec<u8>>);

/// A map of its own, empty when made, gone when the last clone drops.
/// Clones share it. Enforces [`FLAG_DEVICE_UNLOCK_REQUIRED`] against a
/// simulated lock ([`set_device_locked`](Self::set_device_locked)).
#[derive(Clone, Default)]
pub struct MemoryBackend(Arc<Memory>);

#[derive(Default)]
struct Memory {
    items: Mutex<HashMap<String, Stored>>,
    locked: AtomicBool,
}

impl std::fmt::Debug for MemoryBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MemoryBackend").finish()
    }
}

impl MemoryBackend {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// While set, keys with [`FLAG_DEVICE_UNLOCK_REQUIRED`] give
    /// [`KeyStoreError::DeviceLocked`].
    pub fn set_device_locked(&self, locked: bool) {
        self.0.locked.store(locked, Ordering::Relaxed);
    }

    fn items(&self) -> MutexGuard<'_, HashMap<String, Stored>> {
        self.0.items.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Backend for MemoryBackend {
    fn supported_flags(&self) -> u8 {
        FLAG_DEVICE_UNLOCK_REQUIRED
    }

    fn get(&self, name: &str) -> Result<Option<Stored>, KeyStoreError> {
        match self.items().get(name) {
            Some((flags, _))
                if flags & FLAG_DEVICE_UNLOCK_REQUIRED != 0
                    && self.0.locked.load(Ordering::Relaxed) =>
            {
                Err(KeyStoreError::DeviceLocked)
            }
            Some((flags, envelope)) => Ok(Some((*flags, envelope.clone()))),
            None => Ok(None),
        }
    }

    fn put(&self, name: &str, flags: u8, envelope: &[u8]) -> Result<(), KeyStoreError> {
        self.items()
            .insert(name.to_owned(), (flags, Zeroizing::new(envelope.to_vec())));
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        Ok(self.items().remove(name).is_some())
    }
}
