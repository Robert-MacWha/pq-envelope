use std::marker::PhantomData;

use crate::{aead::Aead, kdf::Kdf, kem::Kem};

pub mod aead;
pub mod kdf;
pub mod kem;

pub trait Suite {
    const ID: &'static [u8];
    const WINDOW: u64;
    type Kem: Kem;
    type Kdf: Kdf;
    type Aead: Aead;

    fn keygen(
        seed: &<Self::Kem as Kem>::Seed,
    ) -> (
        <Self::Kem as Kem>::DecapsulationKey,
        <Self::Kem as Kem>::EncapsulationKey,
    ) {
        Self::Kem::keygen(seed)
    }

    /// Opens a new channel to the party with the given encapsulation key.
    fn open_channel(
        ek: &<Self::Kem as Kem>::EncapsulationKey,
        m: &<Self::Kem as Kem>::Randomness,
    ) -> (Init<Self>, SendChannel<Self>)
    where
        Self: Sized,
    {
        let (ct, ss) = Self::Kem::encapsulate(ek, m);

        let init = Init {
            ciphertext: ct,
            _suite: PhantomData,
        };
        let send_ch = SendChannel {
            root: ss,
            next: 0,
            _suite: PhantomData,
        };

        (init, send_ch)
    }

    fn accept(dk: &<Self::Kem as Kem>::DecapsulationKey, init: &Init<Self>) -> RecvChannel<Self>
    where
        Self: Sized,
    {
        let ss = Self::Kem::decapsulate(dk, &init.ciphertext);

        RecvChannel {
            root: ss,
            latest: 0,
            skipped: Vec::new(),
            _suite: PhantomData,
        }
    }
}

pub struct Init<S: Suite> {
    ciphertext: Ciphertext<S>,
    _suite: PhantomData<S>,
}

pub struct SendChannel<S: Suite> {
    root: SharedSecret<S>,
    next: u64,
    _suite: PhantomData<S>,
}

pub struct RecvChannel<S: Suite> {
    root: SharedSecret<S>,
    latest: u64,
    skipped: Vec<u64>,
    _suite: PhantomData<S>,
}

type KemOf<S> = <S as Suite>::Kem;
// type EncapsulationKey<S> = <KemOf<S> as Kem>::EncapsulationKey;
// type DecapsulationKey<S> = <KemOf<S> as Kem>::DecapsulationKey;
type Ciphertext<S> = <KemOf<S> as Kem>::Ciphertext;
type SharedSecret<S> = <KemOf<S> as Kem>::SharedSecret;
// type Random<S> = <KemOf<S> as Kem>::Randomness;

impl<S: Suite> SendChannel<S> {
    /// Seals the given plaintext for sending over the channel. Returns the ciphertext on success.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ()> {
        let i = self.next;
        self.next = i.checked_add(1).ok_or(())?;

        let key = derive_key::<S>(i, &self.root);
        Ok(S::Aead::seal(&key, &[], plaintext))
    }
}

impl<S: Suite> RecvChannel<S> {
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

fn derive_key<S: Suite>(i: u64, root: &SharedSecret<S>) -> <S::Aead as Aead>::Key {
    let prk = S::Kdf::extract(S::ID, root.as_ref());

    let mut key = <S::Aead as Aead>::Key::default();
    S::Kdf::expand(&prk, &[b"key", &i.to_be_bytes()], key.as_mut());
    key
}

#[cfg(test)]
mod tests;
