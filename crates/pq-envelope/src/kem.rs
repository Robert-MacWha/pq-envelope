/// Key Encapsulation Mechanism (KEM)
pub trait Kem {
    type EncapsulationKey: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>;
    type DecapsulationKey;
    type Ciphertext: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>;
    type SharedSecret: AsRef<[u8]>;
    type Seed: Default + AsMut<[u8]>;
    type Randomness: Default + AsMut<[u8]>;

    fn keygen(seed: &Self::Seed) -> (Self::DecapsulationKey, Self::EncapsulationKey);
    fn encapsulation_key(dk: &Self::DecapsulationKey) -> Self::EncapsulationKey;
    fn encapsulate(
        ek: &Self::EncapsulationKey,
        m: &Self::Randomness,
    ) -> (Self::Ciphertext, Self::SharedSecret);
    fn decapsulate(dk: &Self::DecapsulationKey, ct: &Self::Ciphertext) -> Self::SharedSecret;
}
