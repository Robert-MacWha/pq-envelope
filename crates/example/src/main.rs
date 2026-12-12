use pq_envelope::{
    Envelope, Suite,
    backend::rust_crypto::{Aes256GcmSiv, HkdfSha256, XWing},
};

/// A custom suite built from the RustCrypto primitives.
pub struct ExampleSuite;

impl Suite for ExampleSuite {
    const ID: &'static [u8] = b"example";
    const WINDOW: u64 = 16;
    type Tag = [u8; 4];

    type Kem = XWing;
    type Kdf = HkdfSha256;
    type Aead = Aes256GcmSiv;
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Receiver generates key pair
    let mut rng = rand::rng();
    let (dk, ek) = ExampleSuite::keygen(&mut rng);

    // Sender opens a channel with the KEM step and then sends a message
    let (init, mut send_ch) = ExampleSuite::open_channel(&ek, &mut rng, &[5; 32]);
    let data = send_ch.seal(b"message").unwrap();

    // Recipient receives the channel initialization
    let mut recv_ch = ExampleSuite::accept(&dk, &init).unwrap();
    let received_data = recv_ch.open(&data).unwrap();

    assert_eq!(received_data, b"message");

    Ok(())
}
