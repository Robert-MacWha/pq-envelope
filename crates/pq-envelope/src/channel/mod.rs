use crate::{Suite, aead::Aead, kdf::Kdf, kem::Kem};

pub use init::Init;
pub use recv::RecvChannel;
pub use send::SendChannel;

mod init;
mod recv;
mod send;

type KemOf<S> = <S as Suite>::Kem;
type Ciphertext<S> = <KemOf<S> as Kem>::Ciphertext;
type SharedSecret<S> = <KemOf<S> as Kem>::SharedSecret;

fn derive_key<S: Suite>(i: u64, root: &SharedSecret<S>) -> <S::Aead as Aead>::Key {
    let prk = S::Kdf::extract(S::ID, root.as_ref());

    let mut key = <S::Aead as Aead>::Key::default();
    S::Kdf::expand(&prk, &[b"key", &i.to_be_bytes()], key.as_mut());
    key
}
