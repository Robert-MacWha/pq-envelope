use std::{fmt, marker::PhantomData};

use rand_core::CryptoRng;

use crate::{
    AuthSuite, Suite,
    aead::Aead,
    channel::{Direction, auth_message, derive_auth_key, derive_auth_tag, derive_key, derive_tag},
    dsa::Dsa,
    kdf::Kdf,
};

/// A sending channel for encrypting and authenticating messages.
pub struct SendChannel<S: Suite> {
    root: <S::Kdf as Kdf>::Prk,
    dir: Direction,
    next: u64,
    _suite: PhantomData<S>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("channel message indices exhausted")]
    IndexExhausted,
}

#[cfg(feature = "serde")]
#[derive(serde::Serialize, serde::Deserialize)]
enum SendState {
    V1 {
        root: Vec<u8>,
        dir: Direction,
        next: u64,
    },
}

impl<S: Suite> SendChannel<S> {
    pub(crate) fn new(root: <S::Kdf as Kdf>::Prk, dir: Direction) -> Self {
        Self::resume(root, dir, 0)
    }

    pub(crate) fn resume(root: <S::Kdf as Kdf>::Prk, dir: Direction, next: u64) -> Self {
        Self {
            root,
            dir,
            next,
            _suite: PhantomData,
        }
    }

    pub fn root(&self) -> &<S::Kdf as Kdf>::Prk {
        &self.root
    }

    pub fn next(&self) -> u64 {
        self.next
    }

    /// Seals the given plaintext for sending over the channel.
    ///
    /// Returns the ciphertext on success.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let i = self.next;
        self.next = i.checked_add(1).ok_or(SealError::IndexExhausted)?;

        let key = derive_key::<S>(self.dir, i, &self.root);
        let ct = S::Aead::seal(&key, &[], plaintext);
        Ok(ct)
    }

    /// Seals the given plaintext for sending over the channel.
    ///
    /// Returns the ciphertext and a viewing tag on success.
    pub fn seal_tagged(&mut self, pt: &[u8]) -> Result<(S::Tag, Vec<u8>), SealError> {
        let i = self.next;

        let tag = derive_tag::<S>(self.dir, i, &self.root);
        let ct = self.seal(pt)?;

        Ok((tag, ct))
    }
}

impl<S: AuthSuite> SendChannel<S> {
    /// Seals a message that authenticates this channel as sent by the holder of `sk`.
    pub fn seal_auth<R: CryptoRng + ?Sized>(
        &self,
        sk: &<S::Dsa as Dsa>::SigningKey,
        vk: &<S::Dsa as Dsa>::VerifyingKey,
        rng: &mut R,
    ) -> Vec<u8> {
        let mut rnd = <S::Dsa as Dsa>::Randomness::default();
        rng.fill_bytes(rnd.as_mut());
        self.seal_auth_seed(sk, vk, &rnd)
    }

    /// Seals an authentication message ([`Self::seal_auth`]) using `rnd` as the signing randomness.
    pub fn seal_auth_seed(
        &self,
        sk: &<S::Dsa as Dsa>::SigningKey,
        vk: &<S::Dsa as Dsa>::VerifyingKey,
        rnd: &<S::Dsa as Dsa>::Randomness,
    ) -> Vec<u8> {
        let msg = auth_message::<S>(&self.root, vk.as_ref());
        let sig = S::Dsa::sign(sk, &msg, rnd);

        let key = derive_auth_key::<S>(&self.root);
        S::Aead::seal(&key, &[], &[vk.as_ref(), sig.as_ref()].concat())
    }

    /// Seals an authentication message ([`Self::seal_auth`]) with a viewing tag.
    pub fn seal_auth_tagged<R: CryptoRng + ?Sized>(
        &self,
        sk: &<S::Dsa as Dsa>::SigningKey,
        vk: &<S::Dsa as Dsa>::VerifyingKey,
        rng: &mut R,
    ) -> (S::Tag, Vec<u8>) {
        let tag = derive_auth_tag::<S>(&self.root);
        (tag, self.seal_auth(sk, vk, rng))
    }

    /// Seals a tagged authentication message ([`Self::seal_auth_tagged`]) using `rnd` as the signing randomness.
    pub fn seal_auth_tagged_seed(
        &self,
        sk: &<S::Dsa as Dsa>::SigningKey,
        vk: &<S::Dsa as Dsa>::VerifyingKey,
        rnd: &<S::Dsa as Dsa>::Randomness,
    ) -> (S::Tag, Vec<u8>) {
        let tag = derive_auth_tag::<S>(&self.root);
        (tag, self.seal_auth_seed(sk, vk, rnd))
    }
}

impl<S: Suite> PartialEq for SendChannel<S> {
    fn eq(&self, other: &Self) -> bool {
        self.root.as_ref() == other.root.as_ref()
            && self.dir == other.dir
            && self.next == other.next
    }
}

impl<S: Suite> fmt::Debug for SendChannel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendChannel")
            .field("root", &"<redacted>")
            .field("dir", &self.dir)
            .field("next", &self.next)
            .finish()
    }
}

#[cfg(feature = "serde")]
impl<S: Suite> serde::Serialize for SendChannel<S> {
    fn serialize<Z: serde::Serializer>(&self, serializer: Z) -> Result<Z::Ok, Z::Error> {
        let state = SendState::V1 {
            root: self.root.as_ref().to_vec(),
            dir: self.dir,
            next: self.next,
        };
        state.serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de, S: Suite> serde::Deserialize<'de> for SendChannel<S> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let SendState::V1 { root, dir, next } = SendState::deserialize(deserializer)?;
        let root = <S::Kdf as Kdf>::Prk::try_from(&root)
            .map_err(|_| D::Error::custom("invalid root key length"))?;
        Ok(Self::resume(root, dir, next))
    }
}
