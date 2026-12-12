use x_wing::kem::common::array::ArrayN;
use x_wing::{Decapsulate, Decapsulator, KeyExport};

use crate::kem::Kem;

/// X-Wing hybrid KEM (ML-KEM-768 + X25519).
pub struct XWing;

/// An X-Wing encapsulation key alongside its encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingEncapsulationKey {
    encoded: x_wing::Key<x_wing::EncapsulationKey>,
    key: x_wing::EncapsulationKey,
}

impl Kem for XWing {
    type EncapsulationKey = XWingEncapsulationKey;
    type DecapsulationKey = x_wing::DecapsulationKey;
    type Ciphertext = x_wing::Ciphertext;
    type SharedSecret = x_wing::SharedKey;
    type Seed = [u8; x_wing::DECAPSULATION_KEY_SIZE];
    type Randomness = ArrayN<u8, { x_wing::ENCAPSULATION_RANDOMNESS_SIZE }>;

    fn keygen(seed: &Self::Seed) -> (Self::DecapsulationKey, Self::EncapsulationKey) {
        let dk = x_wing::DecapsulationKey::from(*seed);
        let ek = Self::encapsulation_key(&dk);
        (dk, ek)
    }

    fn encapsulation_key(dk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        XWingEncapsulationKey::from(dk.encapsulation_key().clone())
    }

    fn encapsulate(
        ek: &Self::EncapsulationKey,
        m: &Self::Randomness,
    ) -> (Self::Ciphertext, Self::SharedSecret) {
        ek.key.encapsulate_deterministic(m)
    }

    fn decapsulate(dk: &Self::DecapsulationKey, ct: &Self::Ciphertext) -> Self::SharedSecret {
        dk.decapsulate(ct)
    }
}

impl From<x_wing::EncapsulationKey> for XWingEncapsulationKey {
    fn from(key: x_wing::EncapsulationKey) -> Self {
        Self {
            encoded: key.to_bytes(),
            key,
        }
    }
}

impl TryFrom<&[u8]> for XWingEncapsulationKey {
    type Error = x_wing::InvalidKey;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        x_wing::EncapsulationKey::try_from(bytes).map(Self::from)
    }
}

impl AsRef<[u8]> for XWingEncapsulationKey {
    fn as_ref(&self) -> &[u8] {
        &self.encoded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulation_key_round_trip() {
        let (_, ek) = XWing::keygen(&[7; 32]);
        assert_eq!(XWingEncapsulationKey::try_from(ek.as_ref()).unwrap(), ek);
    }
}
