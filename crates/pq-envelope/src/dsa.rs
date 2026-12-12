/// Digital Signature Algorithm (DSA).
pub trait Dsa {
    /// Encoded length of a verifying key
    const VERIFYING_KEY_LEN: usize;

    type SigningKey;
    type VerifyingKey: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>;
    type Signature: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>;
    type Seed;
    type Randomness: Default + AsMut<[u8]>;

    fn keygen(seed: &Self::Seed) -> (Self::SigningKey, Self::VerifyingKey);
    fn sign(sk: &Self::SigningKey, msg: &[u8], rnd: &Self::Randomness) -> Self::Signature;
    fn verify(vk: &Self::VerifyingKey, msg: &[u8], sig: &Self::Signature) -> bool;
}
