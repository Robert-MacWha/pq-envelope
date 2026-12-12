use std::marker::PhantomData;

use crate::{Suite, kem::Kem};

/// Initialization message for establishing a new channel.
pub struct Init<S: Suite> {
    ciphertext: <S::Kem as Kem>::Ciphertext,
    confirmation: [u8; 16],
    recovery: Vec<u8>,
    _suite: PhantomData<S>,
}

impl<S: Suite> Init<S> {
    pub(crate) fn new(
        ciphertext: <S::Kem as Kem>::Ciphertext,
        confirmation: [u8; 16],
        recovery: Vec<u8>,
    ) -> Self {
        Self {
            ciphertext,
            confirmation,
            recovery,
            _suite: PhantomData,
        }
    }

    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        let recovery_len = u8::try_from(self.recovery.len()).ok()?;
        let result = [
            &[recovery_len],
            self.recovery.as_slice(),
            &self.confirmation,
            self.ciphertext.as_ref(),
        ]
        .concat();
        Some(result)
    }

    pub fn try_from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&recovery_len, rest) = bytes.split_first()?;
        let (recovery, rest) = rest.split_at_checked(recovery_len as usize)?;
        let (confirmation, ciphertext) = rest.split_first_chunk::<16>()?;
        let ciphertext = <S::Kem as Kem>::Ciphertext::try_from(ciphertext).ok()?;
        Some(Self::new(ciphertext, *confirmation, recovery.to_vec()))
    }

    pub fn ciphertext(&self) -> &<S::Kem as Kem>::Ciphertext {
        &self.ciphertext
    }

    pub fn confirmation(&self) -> &[u8; 16] {
        &self.confirmation
    }

    pub fn recovery(&self) -> &[u8] {
        &self.recovery
    }
}
