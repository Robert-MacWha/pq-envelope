use std::hash::{DefaultHasher, Hash, Hasher};

use crate::{AuthSuite, Suite, aead::Aead, dsa::Dsa, kdf::Kdf, kem::Kem};

/// Toy suite for demonstration and testing purposes.
///
/// Not cryptographically secure in the slightest.
pub struct ToySuite;
pub struct ToyKem;
pub struct ToyKdf;
pub struct ToyAead;
pub struct ToyDsa;

impl Suite for ToySuite {
    const ID: &'static [u8] = b"toy";
    const WINDOW: u64 = 4;
    type Kem = ToyKem;
    type Kdf = ToyKdf;
    type Aead = ToyAead;

    type Tag = [u8; 8];
}

impl AuthSuite for ToySuite {
    type Dsa = ToyDsa;
}

impl Kem for ToyKem {
    type EncapsulationKey = [u8; 32];
    type DecapsulationKey = [u8; 32];
    type Ciphertext = [u8; 32];
    type SharedSecret = [u8; 32];
    type Seed = [u8; 32];
    type Randomness = [u8; 32];

    fn keygen(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        (*seed, *seed)
    }

    fn encapsulation_key(dk: &[u8; 32]) -> [u8; 32] {
        *dk
    }

    fn encapsulate(ek: &[u8; 32], m: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        (*m, xor(ek, m))
    }

    fn decapsulate(dk: &[u8; 32], ct: &[u8; 32]) -> [u8; 32] {
        xor(dk, ct)
    }
}

impl Kdf for ToyKdf {
    type Prk = [u8; 8];

    fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 8] {
        digest(&[salt, ikm])
    }

    fn expand(prk: &[u8; 8], info: &[&[u8]], out: &mut [u8]) {
        for (n, chunk) in out.chunks_mut(8).enumerate() {
            let block = digest(&[prk, &info.concat(), &n.to_be_bytes()]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

impl Aead for ToyAead {
    type Key = [u8; 32];

    fn seal(key: &[u8; 32], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let body = xor_stream(key, plaintext);
        let mac = digest(&[key, ad, &body]);
        [body.as_slice(), &mac].concat()
    }

    fn open(key: &[u8; 32], ad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let split = ciphertext.len().checked_sub(8)?;
        let (body, mac) = ciphertext.split_at(split);
        if digest(&[key, ad, body]) != mac {
            return None;
        }
        Some(xor_stream(key, body))
    }
}

/// Toy "signature" where the signing and verifying keys are equal.
impl Dsa for ToyDsa {
    const VERIFYING_KEY_LEN: usize = 32;
    type SigningKey = [u8; 32];
    type VerifyingKey = [u8; 32];
    type Signature = [u8; 8];
    type Seed = [u8; 32];
    type Randomness = [u8; 32];

    fn keygen(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        (*seed, *seed)
    }

    fn sign(sk: &[u8; 32], msg: &[u8], _rnd: &[u8; 32]) -> [u8; 8] {
        digest(&[sk, msg])
    }

    fn verify(vk: &[u8; 32], msg: &[u8], sig: &[u8; 8]) -> bool {
        &digest(&[vk, msg]) == sig
    }
}

fn digest(parts: &[&[u8]]) -> [u8; 8] {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    h.finish().to_be_bytes()
}

fn xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    std::array::from_fn(|n| a[n] ^ b[n])
}

fn xor_stream(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(n, b)| b ^ digest(&[key, &n.to_be_bytes()])[0])
        .collect()
}
