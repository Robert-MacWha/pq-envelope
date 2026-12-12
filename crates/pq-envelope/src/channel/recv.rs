use crate::{
    AuthSuite, Suite,
    aead::Aead,
    channel::{Direction, auth_message, derive_auth_key, derive_auth_tag, derive_key, derive_tag},
    dsa::Dsa,
    kdf::Kdf,
};
use std::{fmt, marker::PhantomData};

/// A receiving channel for decrypting and authenticating messages.
pub struct RecvChannel<S: Suite> {
    root: <S::Kdf as Kdf>::Prk,
    dir: Direction,
    latest: u64,
    skipped: Vec<u64>,
    _suite: PhantomData<S>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenError {
    #[error("message index {0} is not expected")]
    UnexpectedIndex(u64),
    #[error("failed to decrypt ciphertext")]
    Decrypt,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("failed to decrypt authentication message")]
    Decrypt,
    #[error("malformed authentication message")]
    Malformed,
    #[error("invalid authentication signature")]
    BadSignature,
}

#[cfg(feature = "serde")]
#[derive(serde::Serialize, serde::Deserialize)]
enum RecvState {
    V1 {
        root: Vec<u8>,
        dir: Direction,
        latest: u64,
        skipped: Vec<u64>,
    },
}

impl<S: Suite> RecvChannel<S> {
    pub(crate) fn new(root: <S::Kdf as Kdf>::Prk, dir: Direction) -> Self {
        Self {
            root,
            dir,
            latest: 0,
            skipped: Vec::new(),
            _suite: PhantomData,
        }
    }

    pub fn root(&self) -> &<S::Kdf as Kdf>::Prk {
        &self.root
    }

    pub fn latest(&self) -> u64 {
        self.latest
    }

    /// Opens the given ciphertext. Returns the plaintext on success.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, OpenError> {
        let (i, plaintext) = self
            .candidates()
            .find_map(|i| {
                let key = derive_key::<S>(self.dir, i, &self.root);
                S::Aead::open(&key, &[], ciphertext).map(|pt| (i, pt))
            })
            .ok_or(OpenError::Decrypt)?;

        self.mark_received(i);
        Ok(plaintext)
    }

    /// Opens the given ciphertext at the specified message index. Returns the plaintext on success.
    pub fn open_at(&mut self, i: u64, ct: &[u8]) -> Result<Vec<u8>, OpenError> {
        if !self.candidates().any(|c| c == i) {
            return Err(OpenError::UnexpectedIndex(i));
        }

        let key = derive_key::<S>(self.dir, i, &self.root);
        let pt = S::Aead::open(&key, &[], ct).ok_or(OpenError::Decrypt)?;

        self.mark_received(i);
        Ok(pt)
    }

    /// Returns the expected viewing tag for the specified message index.
    pub fn expected_tag(&self, i: u64) -> S::Tag {
        derive_tag::<S>(self.dir, i, &self.root)
    }

    /// Returns an iterator over the candidate viewing tags and their corresponding message indices.
    pub fn expected_tags(&self) -> impl Iterator<Item = (S::Tag, u64)> {
        self.candidates().map(|i| (self.expected_tag(i), i))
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

impl<S: AuthSuite> RecvChannel<S> {
    /// Opens an authentication message. Returns the sender's verifying key on success.
    pub fn open_auth(&self, ct: &[u8]) -> Result<<S::Dsa as Dsa>::VerifyingKey, AuthError> {
        let key = derive_auth_key::<S>(&self.root);
        let pt = S::Aead::open(&key, &[], ct).ok_or(AuthError::Decrypt)?;

        let (vk, sig) = pt
            .split_at_checked(S::Dsa::VERIFYING_KEY_LEN)
            .ok_or(AuthError::Malformed)?;
        let vk = <S::Dsa as Dsa>::VerifyingKey::try_from(vk).map_err(|_| AuthError::Malformed)?;
        let sig = <S::Dsa as Dsa>::Signature::try_from(sig).map_err(|_| AuthError::Malformed)?;

        let msg = auth_message::<S>(&self.root, vk.as_ref());
        if !S::Dsa::verify(&vk, &msg, &sig) {
            return Err(AuthError::BadSignature);
        }

        Ok(vk)
    }

    /// Returns the expected viewing tag for this channel's authentication message.
    pub fn expected_auth_tag(&self) -> S::Tag {
        derive_auth_tag::<S>(&self.root)
    }
}

impl<S: Suite> PartialEq for RecvChannel<S> {
    fn eq(&self, other: &Self) -> bool {
        self.root.as_ref() == other.root.as_ref()
            && self.dir == other.dir
            && self.latest == other.latest
            && self.skipped == other.skipped
    }
}

impl<S: Suite> fmt::Debug for RecvChannel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvChannel")
            .field("root", &"<redacted>")
            .field("dir", &self.dir)
            .field("latest", &self.latest)
            .field("skipped", &self.skipped)
            .finish()
    }
}

#[cfg(feature = "serde")]
impl<S: Suite> serde::Serialize for RecvChannel<S> {
    fn serialize<Z: serde::Serializer>(&self, serializer: Z) -> Result<Z::Ok, Z::Error> {
        let state = RecvState::V1 {
            root: self.root.as_ref().to_vec(),
            dir: self.dir,
            latest: self.latest,
            skipped: self.skipped.clone(),
        };
        state.serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de, S: Suite> serde::Deserialize<'de> for RecvChannel<S> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let RecvState::V1 {
            root,
            dir,
            latest,
            skipped,
        } = RecvState::deserialize(deserializer)?;
        let root = <S::Kdf as Kdf>::Prk::try_from(&root)
            .map_err(|_| D::Error::custom("invalid root key length"))?;
        Ok(Self {
            root,
            dir,
            latest,
            skipped,
            _suite: PhantomData,
        })
    }
}
