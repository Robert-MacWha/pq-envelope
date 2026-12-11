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

    pub fn from_bytes(bytes: &[u8]) -> Self {
        todo!()
    }

    pub fn ciphertext(&self) -> &<S::Kem as Kem>::Ciphertext {
        &self.ciphertext
    }

    pub fn confirmation(&self) -> &[u8; 16] {
        &self.confirmation
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        todo!()
    }
}
