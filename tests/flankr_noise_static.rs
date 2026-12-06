//! A Noise static key sealed by flankr's companion reads through
//! `EngineVault` (the extraction plan's step 4).
//!
//! `fixtures/flankr-noise-static-5d9f7c5.envelope` is the envelope the
//! engine wrote for a key generated as flankr's `NoiseStatic` (its code
//! copied verbatim from flankr's `apps/companion/src/keys.rs` at 5d9f7c5,
//! lines 43 to 84), under the name `noise.static` with no flags:
//! `[kind length][kind][the key's 32 bytes]`, kind
//! `flankr.noise.x25519.v1`. Its public key and its Diffie-Hellman with
//! `PEER` are what flankr's code gave for it.
#![cfg(feature = "memory")]

use libkeychain::adapter::{EngineVault, NoiseKind, X25519};
use libkeychain::engine::{self, Backend};
use libkeychain::memory::MemoryBackend;
use libkeychain::vault::{KeyVault, NoiseKey, NoiseSecret, with_key};

const ENVELOPE: &[u8] = include_bytes!("fixtures/flankr-noise-static-5d9f7c5.envelope");

/// The public key flankr's `NoiseStatic::public` gave.
const PUBLIC: &str = "e6e45b79639e502f6329a1d94d627dd264da90c1ad98a132e2c606a31aebf368";
/// The public key of 32 bytes of 0x42.
const PEER: &str = "132c442be010fbd57e72603328aa76e71fccc1503aae219327d14d9c9993f472";
/// flankr's `NoiseStatic::dh` with `PEER`.
const SHARED: &str = "a6b637f04d04ea96ffd0941b435c5d647c4d892e9112f338ca704cee71f96d67";

struct Flankr;
impl NoiseKind for Flankr {
    const KIND: &'static str = "flankr.noise.x25519.v1";
}

fn bytes(hex: &str) -> [u8; 32] {
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn a_key_flankr_sealed_reads_through_engine_vault() {
    let backend = MemoryBackend::new();
    backend.put("noise.static", 0, ENVELOPE).unwrap();
    let vault = EngineVault::<Flankr, _>::new(backend);

    assert_eq!(vault.public("noise.static"), Ok(bytes(PUBLIC)));
    assert_eq!(
        with_key(&vault, "noise.static", |key| key.dh(&bytes(PEER))),
        Ok(Some(bytes(SHARED)))
    );
    assert_eq!(
        engine::public::<X25519<Flankr>>(vault.backend(), "noise.static"),
        Ok(bytes(PUBLIC))
    );
    // Read, not rewritten: the kind is current, so nothing migrates.
    let (flags, stored) = vault.backend().get("noise.static").unwrap().unwrap();
    assert_eq!((flags, stored.as_slice()), (0, ENVELOPE));
}

#[test]
fn the_fixture_is_the_kind_then_the_key() {
    let kind = Flankr::KIND.as_bytes();
    assert_eq!(ENVELOPE.len(), 1 + kind.len() + 32);
    assert_eq!(usize::from(ENVELOPE[0]), kind.len());
    assert_eq!(&ENVELOPE[1..1 + kind.len()], kind);
    // The same 32 bytes as a NoiseSecret agree with flankr's results.
    let secret = NoiseSecret::from_slice(&ENVELOPE[1 + kind.len()..]).unwrap();
    assert_eq!(secret.public(), bytes(PUBLIC));
    assert_eq!(secret.dh(&bytes(PEER)), Some(bytes(SHARED)));
    assert_eq!(
        NoiseSecret::from_slice(&[0x42; 32]).unwrap().public(),
        bytes(PEER)
    );
}
