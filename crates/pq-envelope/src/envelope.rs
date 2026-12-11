use crate::{Init, RecvChannel, SendChannel, Suite, kdf::Kdf, kem::Kem};

pub trait Envelope: Suite {
    /// Generates a new key pair for the KEM.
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
    ) -> (Init<Self>, SendChannel<Self>) {
        let (ct, ss) = Self::Kem::encapsulate(ek, m);

        let root = Self::Kdf::extract(Self::ID, ss.as_ref());
        let conf = derive_confirm::<Self>(&root);

        (Init::new(ct, conf), SendChannel::new(root))
    }

    /// Accepts a channel initialization from a sender and returns a receiving channel.
    ///
    /// Returns `None` if the initialization was not for this recipient.
    fn accept(
        dk: &<Self::Kem as Kem>::DecapsulationKey,
        init: &Init<Self>,
    ) -> Option<RecvChannel<Self>> {
        let ss = Self::Kem::decapsulate(dk, init.ciphertext());

        let root = Self::Kdf::extract(Self::ID, ss.as_ref());
        let conf = derive_confirm::<Self>(&root);
        if &conf != init.confirmation() {
            return None;
        }

        Some(RecvChannel::new(root))
    }
}

impl<S: Suite> Envelope for S {}

fn derive_confirm<S: Suite>(root: &<S::Kdf as Kdf>::Prk) -> [u8; 16] {
    let mut conf = [0u8; 16];
    S::Kdf::expand(&root, &[b"confirm"], &mut conf);
    conf
}
