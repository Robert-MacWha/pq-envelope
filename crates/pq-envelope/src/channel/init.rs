use std::marker::PhantomData;

use crate::{Suite, channel::Ciphertext};

pub struct Init<S: Suite> {
    ciphertext: Ciphertext<S>,
    _suite: PhantomData<S>,
}

impl<S: Suite> Init<S> {
    pub fn new(ciphertext: Ciphertext<S>) -> Self {
        Self {
            ciphertext,
            _suite: PhantomData,
        }
    }

    pub fn ciphertext(&self) -> &Ciphertext<S> {
        &self.ciphertext
    }
}
