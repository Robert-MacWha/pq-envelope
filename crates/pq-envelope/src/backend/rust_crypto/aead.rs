use aes_gcm_siv::aead::{Aead as _, KeyInit, Payload};

use crate::aead::Aead;

/// AES-256-GCM-SIV with a fixed all-zero nonce.
///
/// Every key the envelope derives is unique to a channel and message index, except the
/// channel's auth key which may seal several AUTH messages. GCM-SIV is nonce-misuse resistant,
/// so a repeated key and nonce only reveals whether two plaintexts are equal.
pub struct Aes256GcmSiv;

const NONCE: [u8; 12] = [0; 12];

impl Aead for Aes256GcmSiv {
    type Key = [u8; 32];

    fn seal(key: &Self::Key, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let payload = Payload {
            msg: plaintext,
            aad: ad,
        };
        cipher(key)
            .encrypt(&NONCE.into(), payload)
            .expect("plaintext within AES-GCM-SIV length limit")
    }

    fn open(key: &Self::Key, ad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let payload = Payload {
            msg: ciphertext,
            aad: ad,
        };
        cipher(key).decrypt(&NONCE.into(), payload).ok()
    }
}

fn cipher(key: &[u8; 32]) -> aes_gcm_siv::Aes256GcmSiv {
    aes_gcm_siv::Aes256GcmSiv::new(&(*key).into())
}
