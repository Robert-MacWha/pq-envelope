use std::marker::PhantomData;

use crate::{Suite, aead::Aead, channel::SharedSecret, channel::derive_key};

pub struct SendChannel<S: Suite> {
    root: SharedSecret<S>,
    next: u64,
    _suite: PhantomData<S>,
}

impl<S: Suite> SendChannel<S> {
    pub(crate) fn new(root: SharedSecret<S>) -> Self {
        Self {
            root,
            next: 0,
            _suite: PhantomData,
        }
    }

    /// Seals the given plaintext for sending over the channel. Returns the ciphertext on success.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ()> {
        let i = self.next;
        self.next = i.checked_add(1).ok_or(())?;

        let key = derive_key::<S>(i, &self.root);
        Ok(S::Aead::seal(&key, &[], plaintext))
    }
}
