use std::marker::PhantomData;

use crate::{
    Suite,
    aead::Aead,
    channel::{derive_key, derive_tag},
    kdf::Kdf,
};

pub struct SendChannel<S: Suite> {
    root: <S::Kdf as Kdf>::Prk,
    next: u64,
    _suite: PhantomData<S>,
}

impl<S: Suite> SendChannel<S> {
    pub(crate) fn new(root: <S::Kdf as Kdf>::Prk) -> Self {
        Self {
            root,
            next: 0,
            _suite: PhantomData,
        }
    }

    /// Seals the given plaintext for sending over the channel.
    ///
    /// Returns the ciphertext on success.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ()> {
        let i = self.next;
        self.next = i.checked_add(1).ok_or(())?;

        let key = derive_key::<S>(i, &self.root);
        let ct = S::Aead::seal(&key, &[], plaintext);
        Ok(ct)
    }

    /// Seals the given plaintext for sending over the channel.
    ///
    /// Returns the ciphertext and a viewing tag on success.
    pub fn seal_tagged(&mut self, pt: &[u8]) -> Result<(S::Tag, Vec<u8>), ()> {
        let i = self.next;

        let tag = derive_tag::<S>(i, &self.root);
        let ct = self.seal(pt)?;

        Ok((tag, ct))
    }
}
