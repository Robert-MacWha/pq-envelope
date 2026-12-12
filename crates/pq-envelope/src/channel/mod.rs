use crate::{AuthSuite, Suite, aead::Aead, kdf::Kdf};

pub use init::Init;
pub use recovery::RecoveryChannel;
pub use recv::{AuthError, OpenError, RecvChannel};
pub use send::{SealError, SendChannel};

mod init;
mod recovery;
mod recv;
mod send;

const KEY: &[u8] = b"key";
const TAG: &[u8] = b"tag";
const AUTH_KEY: &[u8] = b"auth-key";
const AUTH_TAG: &[u8] = b"auth-tag";
const AUTH_BIND: &[u8] = b"auth-bind";

const AUTH_PREFIX: &[u8] = b"auth";
const AUTH_BIND_LEN: usize = 32;

/// The direction messages flow on a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Direction {
    Initiator = 0,
    Responder = 1,
}

fn derive_key<S: Suite>(
    dir: Direction,
    i: u64,
    root: &<S::Kdf as Kdf>::Prk,
) -> <S::Aead as Aead>::Key {
    let mut key = <S::Aead as Aead>::Key::default();
    S::Kdf::expand(root, &[KEY, &[dir as u8], &i.to_be_bytes()], key.as_mut());
    key
}

fn derive_tag<S: Suite>(dir: Direction, i: u64, root: &<S::Kdf as Kdf>::Prk) -> S::Tag {
    let mut tag = S::Tag::default();
    S::Kdf::expand(root, &[TAG, &[dir as u8], &i.to_be_bytes()], tag.as_mut());
    tag
}

fn derive_auth_key<S: Suite>(root: &<S::Kdf as Kdf>::Prk) -> <S::Aead as Aead>::Key {
    let mut key = <S::Aead as Aead>::Key::default();
    S::Kdf::expand(root, &[AUTH_KEY], key.as_mut());
    key
}

fn derive_auth_tag<S: Suite>(root: &<S::Kdf as Kdf>::Prk) -> S::Tag {
    let mut tag = S::Tag::default();
    S::Kdf::expand(root, &[AUTH_TAG], tag.as_mut());
    tag
}

fn auth_message<S: AuthSuite>(root: &<S::Kdf as Kdf>::Prk, vk: &[u8]) -> Vec<u8> {
    let mut bind = [0u8; AUTH_BIND_LEN];
    S::Kdf::expand(root, &[AUTH_BIND], &mut bind);
    [AUTH_PREFIX, S::ID, vk, &bind].concat()
}
