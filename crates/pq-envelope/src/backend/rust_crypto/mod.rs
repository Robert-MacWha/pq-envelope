use crate::{AuthSuite, Suite};

pub use aead::Aes256GcmSiv;
pub use dsa::{MlDsa44, MlDsa44Signature, MlDsa44VerifyingKey};
pub use kdf::HkdfSha256;
pub use kem::{XWing, XWingEncapsulationKey};

mod aead;
mod dsa;
mod kdf;
mod kem;

/// Default suite combining the [RustCrypto](https://github.com/RustCrypto) adapters.
///
/// - [`XWing`] - ML-KEM-768 + X25519 hybrid KEM (X-Wing)
/// - [`HkdfSha256`] - HKDF with SHA-256
/// - [`Aes256GcmSiv`] - AES-256-GCM-SIV
/// - [`MlDsa44`] - ML-DSA-44 (FIPS 204)
///
/// Message lengths:
/// - `init` - 1185
/// - `auth` - 3748
/// - `message` - 16 + plaintext
/// - `viewing tag` - 8
pub struct RustCryptoSuite;

impl Suite for RustCryptoSuite {
    const ID: &'static [u8] = b"pq-envelope/xwing-hkdfsha256-aes256gcmsiv-mldsa44/v1";
    const WINDOW: u64 = 32;
    type Tag = [u8; 8];

    type Kem = XWing;
    type Kdf = HkdfSha256;
    type Aead = Aes256GcmSiv;
}

impl AuthSuite for RustCryptoSuite {
    type Dsa = MlDsa44;
}
