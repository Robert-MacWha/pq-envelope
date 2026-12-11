use crate::{Suite, aead::Aead, kdf::Kdf};

pub use init::Init;
pub use recv::RecvChannel;
pub use send::SendChannel;

mod init;
mod recv;
mod send;

fn derive_key<S: Suite>(i: u64, root: &<S::Kdf as Kdf>::Prk) -> <S::Aead as Aead>::Key {
    let mut key = <S::Aead as Aead>::Key::default();
    S::Kdf::expand(&root, &[b"key", &i.to_be_bytes()], key.as_mut());
    key
}
