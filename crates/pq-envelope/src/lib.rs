#![doc = include_str!("../README.md")]

use std::hash::Hash;

use crate::{aead::Aead, dsa::Dsa, kdf::Kdf, kem::Kem};
pub use channel::{
    AuthError, Init, OpenError, RecoveryChannel, RecvChannel, SealError, SendChannel,
};
pub use envelope::Envelope;

pub mod aead;
pub mod backend;
mod channel;
pub mod dsa;
mod envelope;
pub mod kdf;
pub mod kem;

/// A cryptographic suite specifying the algorithms used by this envelope implementation.
pub trait Suite: Sized {
    const ID: &'static [u8];
    const WINDOW: u64;
    type Tag: Default + Eq + Hash + AsRef<[u8]> + AsMut<[u8]>;

    type Kem: Kem;
    type Kdf: Kdf;
    type Aead: Aead;
}

/// A suite extension enabling sender authentication.
pub trait AuthSuite: Suite {
    type Dsa: Dsa;
}

#[cfg(test)]
mod tests;
