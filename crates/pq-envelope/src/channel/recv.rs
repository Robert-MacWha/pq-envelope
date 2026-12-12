use crate::{
    Suite,
    aead::Aead,
    channel::{derive_key, derive_tag},
    kdf::Kdf,
};
use std::marker::PhantomData;

pub struct RecvChannel<S: Suite> {
    root: <S::Kdf as Kdf>::Prk,
    latest: u64,
    skipped: Vec<u64>,
    _suite: PhantomData<S>,
}

impl<S: Suite> RecvChannel<S> {
    pub(crate) fn new(root: <S::Kdf as Kdf>::Prk) -> Self {
        Self {
            root,
            latest: 0,
            skipped: Vec::new(),
            _suite: PhantomData,
        }
    }

    /// Opens the given ciphertext. Returns the plaintext on success.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
        let (i, plaintext) = self
            .candidates()
            .find_map(|i| {
                let key = derive_key::<S>(i, &self.root);
                S::Aead::open(&key, &[], ciphertext).map(|pt| (i, pt))
            })
            .ok_or(())?;

        self.mark_received(i);
        Ok(plaintext)
    }

    /// Returns the expected viewing tag for the specified message index.
    pub fn expected_tag(&self, i: u64) -> S::Tag {
        derive_tag::<S>(i, &self.root)
    }

    /// Returns an iterator over the candidate viewing tags and their corresponding message indices.
    pub fn expected_tags(&self) -> impl Iterator<Item = (S::Tag, u64)> {
        self.candidates().map(|i| (self.expected_tag(i), i))
    }

    /// Opens the given ciphertext at the specified message index. Returns the plaintext on success.
    pub fn open_at(&mut self, i: u64, ct: &[u8]) -> Result<Vec<u8>, ()> {
        if !self.candidates().any(|c| c == i) {
            return Err(());
        }

        let key = derive_key::<S>(i, &self.root);
        let pt = S::Aead::open(&key, &[], ct).ok_or(())?;

        self.mark_received(i);
        Ok(pt)
    }

    /// Returns an iterator over the skipped and upcoming message indices.
    fn candidates(&self) -> impl Iterator<Item = u64> + '_ {
        let ahead = self.latest..self.latest.saturating_add(S::WINDOW);
        self.skipped.iter().copied().chain(ahead)
    }

    /// Records index `i` as received.
    fn mark_received(&mut self, i: u64) {
        if i < self.latest {
            self.skipped.retain(|&s| s != i);
            return;
        }

        self.skipped.extend(self.latest..i);
        self.latest = i + 1;

        let excess = self.skipped.len().saturating_sub(S::WINDOW as usize);
        self.skipped.drain(..excess);
    }
}
