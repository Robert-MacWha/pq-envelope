/// Key Derivation Function (KDF).
pub trait Kdf {
    type Prk: Clone + AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>;
    fn extract(salt: &[u8], ikm: &[u8]) -> Self::Prk;
    fn expand(prk: &Self::Prk, info: &[&[u8]], out: &mut [u8]);
}
