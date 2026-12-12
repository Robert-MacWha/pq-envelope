use std::hash::Hash;

use crate::{aead::Aead, kdf::Kdf, kem::Kem};
pub use channel::{Init, RecvChannel, SendChannel};
pub use envelope::Envelope;

pub mod aead;
mod channel;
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

#[cfg(test)]
mod tests;
