use crate::{Init, RecvChannel, SendChannel, Suite, kem::Kem};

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

        let init = Init::new(ct);
        let send_ch = SendChannel::new(ss);

        (init, send_ch)
    }

    /// Accepts a channel initialization from a sender and returns a receiving channel.
    fn accept(dk: &<Self::Kem as Kem>::DecapsulationKey, init: &Init<Self>) -> RecvChannel<Self> {
        let ss = Self::Kem::decapsulate(dk, init.ciphertext());
        RecvChannel::new(ss)
    }
}

impl<S: Suite> Envelope for S {}
