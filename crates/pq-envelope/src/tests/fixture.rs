use crate::{AuthSuite, dsa::Dsa, kem::Kem};

/// Deterministic seeds and randomness for a suite during testing
pub trait Fixture: AuthSuite {
    fn kem_seed(n: u8) -> <Self::Kem as Kem>::Seed;
    fn kem_randomness(n: u8) -> <Self::Kem as Kem>::Randomness;
    fn dsa_seed(n: u8) -> <Self::Dsa as Dsa>::Seed;
    fn dsa_randomness(n: u8) -> <Self::Dsa as Dsa>::Randomness;
}

impl Fixture for crate::backend::toy::ToySuite {
    fn kem_seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn kem_randomness(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn dsa_seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn dsa_randomness(n: u8) -> [u8; 32] {
        [n; 32]
    }
}

#[cfg(feature = "rust-crypto")]
impl Fixture for crate::backend::rust_crypto::RustCryptoSuite {
    fn kem_seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn kem_randomness(n: u8) -> <crate::backend::rust_crypto::XWing as Kem>::Randomness {
        [n; 64].into()
    }

    fn dsa_seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn dsa_randomness(n: u8) -> [u8; 32] {
        [n; 32]
    }
}
