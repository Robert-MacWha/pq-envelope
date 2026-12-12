/// Authenticated Encryption with Associated Data (AEAD) algorithm.
///
/// Implementations must be nonce-misuse resistant.
pub trait Aead {
    type Key: Default + AsMut<[u8]>;
    fn seal(key: &Self::Key, ad: &[u8], plaintext: &[u8]) -> Vec<u8>;
    fn open(key: &Self::Key, ad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>>;
}
