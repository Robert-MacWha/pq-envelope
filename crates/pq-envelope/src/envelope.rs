use crate::{
    Init, RecoveryChannel, RecvChannel, SendChannel, Suite, aead::Aead, channel::Direction,
    kdf::Kdf, kem::Kem,
};
use rand_core::CryptoRng;

pub trait Envelope: Suite {
    /// Generates a new key pair for the KEM from `rng`.
    fn keygen<R: CryptoRng + ?Sized>(
        rng: &mut R,
    ) -> (
        <Self::Kem as Kem>::DecapsulationKey,
        <Self::Kem as Kem>::EncapsulationKey,
    ) {
        let mut seed = <Self::Kem as Kem>::Seed::default();
        rng.fill_bytes(seed.as_mut());
        Self::Kem::keygen(&seed)
    }

    /// Deterministically generates a new key pair for the KEM from `seed`.
    fn keygen_seed(
        seed: &<Self::Kem as Kem>::Seed,
    ) -> (
        <Self::Kem as Kem>::DecapsulationKey,
        <Self::Kem as Kem>::EncapsulationKey,
    ) {
        Self::Kem::keygen(seed)
    }

    /// Opens a new channel to the party with the given encapsulation key.
    ///
    /// Returns the INIT message and the sending and receiving halves of the channel.
    ///
    /// Channels can be accepted by the intended recipient using [`Self::accept`],
    /// or recovered by the sender using [`Self::recover`].
    fn open_channel<R: CryptoRng + ?Sized>(
        ek: &<Self::Kem as Kem>::EncapsulationKey,
        rng: &mut R,
        recovery_secret: &[u8; 32],
    ) -> (Init<Self>, SendChannel<Self>, RecvChannel<Self>) {
        let mut m = <Self::Kem as Kem>::Randomness::default();
        rng.fill_bytes(m.as_mut());
        Self::open_channel_seed(ek, &m, recovery_secret)
    }

    /// Deterministically opens a new channel using `m` as the KEM encapsulation randomness.
    ///
    /// See [`Self::open_channel`].
    fn open_channel_seed(
        ek: &<Self::Kem as Kem>::EncapsulationKey,
        m: &<Self::Kem as Kem>::Randomness,
        recovery_secret: &[u8; 32],
    ) -> (Init<Self>, SendChannel<Self>, RecvChannel<Self>) {
        let (ct, ss) = Self::Kem::encapsulate(ek, m);

        let root = derive_root::<Self>(&ss, &ct, ek);
        let conf = derive_confirm::<Self>(&root);

        let rec_key = derive_recovery_key::<Self>(recovery_secret, &ct);
        let rec = Self::Aead::seal(&rec_key, &[], root.as_ref());

        let send = SendChannel::new(root.clone(), Direction::Initiator);
        let recv = RecvChannel::new(root, Direction::Responder);
        (Init::new(ct, conf, rec), send, recv)
    }

    /// Accepts a channel initialization from a sender.
    ///
    /// Returns the sending and receiving halves of the channel. Returns `None`
    /// if the initialization was not for this recipient.
    fn accept(
        dk: &<Self::Kem as Kem>::DecapsulationKey,
        init: &Init<Self>,
    ) -> Option<(SendChannel<Self>, RecvChannel<Self>)> {
        let ss = Self::Kem::decapsulate(dk, init.ciphertext());
        let ek = Self::Kem::encapsulation_key(dk);

        let root = derive_root::<Self>(&ss, init.ciphertext(), &ek);
        let conf = derive_confirm::<Self>(&root);
        if &conf != init.confirmation() {
            return None;
        }

        let send = SendChannel::new(root.clone(), Direction::Responder);
        let recv = RecvChannel::new(root, Direction::Initiator);
        Some((send, recv))
    }

    /// Recovers a channel opened with the given recovery secret.
    ///
    /// Returns a recovery channel for scanning the sender's own messages and the receiving half
    /// of the channel. Returns `None` if the initialization was not opened with this recovery
    /// secret.
    fn recover(
        recovery_secret: &[u8; 32],
        init: &Init<Self>,
    ) -> Option<(RecoveryChannel<Self>, RecvChannel<Self>)> {
        let rec_key = derive_recovery_key::<Self>(recovery_secret, init.ciphertext());
        let root = Self::Aead::open(&rec_key, &[], init.recovery())?;
        let root = <Self::Kdf as Kdf>::Prk::try_from(root.as_slice()).ok()?;

        let recv = RecvChannel::new(root.clone(), Direction::Responder);
        Some((RecoveryChannel::new(root), recv))
    }
}

impl<S: Suite> Envelope for S {}

fn derive_root<S: Suite>(
    ss: &<S::Kem as Kem>::SharedSecret,
    ct: &<S::Kem as Kem>::Ciphertext,
    ek: &<S::Kem as Kem>::EncapsulationKey,
) -> <S::Kdf as Kdf>::Prk {
    let ikm = [ss.as_ref(), ct.as_ref(), ek.as_ref()].concat();
    S::Kdf::extract(S::ID, &ikm)
}

fn derive_confirm<S: Suite>(root: &<S::Kdf as Kdf>::Prk) -> [u8; 16] {
    let mut conf = [0u8; 16];
    S::Kdf::expand(root, &[b"confirm"], &mut conf);
    conf
}

fn derive_recovery_key<S: Suite>(
    recovery_secret: &[u8; 32],
    ct: &<S::Kem as Kem>::Ciphertext,
) -> <S::Aead as Aead>::Key {
    let rk = S::Kdf::extract(S::ID, recovery_secret);
    let mut key = <S::Aead as Aead>::Key::default();
    S::Kdf::expand(&rk, &[b"recover".as_slice(), ct.as_ref()], key.as_mut());
    key
}
