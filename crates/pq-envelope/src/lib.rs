use crate::{aead::Aead, kdf::Kdf, kem::Kem};
pub use channel::{Init, RecvChannel, SendChannel};
pub use envelope::Envelope;

pub mod aead;
mod channel;
mod envelope;
pub mod kdf;
pub mod kem;

pub trait Suite: Sized {
    const ID: &'static [u8];
    const WINDOW: u64;
    type Kem: Kem;
    type Kdf: Kdf;
    type Aead: Aead;
}

#[cfg(test)]
mod tests;
