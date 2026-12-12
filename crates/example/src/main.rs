use pq_envelope::{Envelope, Suite, aead::Aead, kdf::Kdf, kem::Kem};

pub struct MlKemSuite;

pub struct KemImpl;
pub struct AeadImpl;
pub struct KdfImpl;

pub struct EK;
pub struct DK;

impl Suite for MlKemSuite {
    const ID: &'static [u8] = b"example";
    const WINDOW: u64 = 32;
    type Tag = [u8; 8];

    type Kem = KemImpl;
    type Aead = AeadImpl;
    type Kdf = KdfImpl;
}

impl Kem for KemImpl {
    type Randomness = [u8; 32];
    type Ciphertext = [u8; 32];
    type SharedSecret = [u8; 32];
    type EncapsulationKey = [u8; 32];
    type DecapsulationKey = [u8; 32];
    type Seed = [u8; 32];

    fn keygen(seed: &Self::Seed) -> (Self::DecapsulationKey, Self::EncapsulationKey) {
        todo!()
    }

    fn encapsulation_key(dk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        todo!()
    }

    fn encapsulate(
        ek: &Self::EncapsulationKey,
        m: &Self::Randomness,
    ) -> (Self::Ciphertext, Self::SharedSecret) {
        todo!()
    }

    fn decapsulate(dk: &Self::DecapsulationKey, ct: &Self::Ciphertext) -> Self::SharedSecret {
        todo!()
    }
}

impl Aead for AeadImpl {
    type Key = [u8; 32];

    fn open(key: &Self::Key, ad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        todo!()
    }

    fn seal(key: &Self::Key, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        todo!()
    }
}

impl Kdf for KdfImpl {
    type Prk = [u8; 32];

    fn expand(prk: &Self::Prk, info: &[&[u8]], out: &mut [u8]) {
        todo!()
    }

    fn extract(salt: &[u8], ikm: &[u8]) -> Self::Prk {
        todo!()
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Receiver generates key pair
    let (dk, ek) = MlKemSuite::keygen(&[0; 32]);

    // Sender opens a channel with the KEM step and then sends a message
    let (init, mut send_ch) = MlKemSuite::open_channel(&ek, &[0; 32], b"sender seed");
    let data = send_ch.seal(b"message").unwrap();

    // Recipient receives the channel initialization
    let mut recv_ch = MlKemSuite::accept(&dk, &init).unwrap();
    let received_data = recv_ch.open(&data).unwrap();

    assert_eq!(received_data, b"message");

    Ok(())
}
