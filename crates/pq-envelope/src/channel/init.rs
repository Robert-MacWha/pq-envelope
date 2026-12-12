use std::marker::PhantomData;

use crate::{Suite, kem::Kem};

pub struct Init<S: Suite> {
    ciphertext: <S::Kem as Kem>::Ciphertext,
    confirmation: [u8; 16],
    _suite: PhantomData<S>,
}

impl<S: Suite> Init<S> {
    pub(crate) fn new(ciphertext: <S::Kem as Kem>::Ciphertext, confirmation: [u8; 16]) -> Self {
        Self {
            ciphertext,
            confirmation,
            _suite: PhantomData,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [self.ciphertext.as_ref(), &self.confirmation].concat()
    }

    pub fn try_from_bytes(bytes: &[u8]) -> Option<Self> {
        let (ciphertext, confirmation) = bytes.split_last_chunk::<16>()?;
        let ciphertext = <S::Kem as Kem>::Ciphertext::try_from(ciphertext).ok()?;
        Some(Self::new(ciphertext, *confirmation))
    }

    pub fn ciphertext(&self) -> &<S::Kem as Kem>::Ciphertext {
        &self.ciphertext
    }

    pub fn confirmation(&self) -> &[u8; 16] {
        &self.confirmation
    }
}

#[cfg(test)]
mod tests {
    use crate::{Envelope, tests::ToySuite};

    use super::*;

    #[test]
    fn to_bytes_and_from_bytes() {
        let (_, ek) = ToySuite::keygen(&[7; 32]);
        let (init, _) = ToySuite::open_channel(&ek, &[8; 32]);

        let bytes = init.to_bytes();
        let parsed = Init::<ToySuite>::try_from_bytes(&bytes).unwrap();
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn try_from_bytes_invalid() {
        // Too short
        assert!(Init::<ToySuite>::try_from_bytes(&[0; 10]).is_none());

        // Too long
        assert!(Init::<ToySuite>::try_from_bytes(&[0; 10000]).is_none());
    }
}
