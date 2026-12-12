use std::hash::{DefaultHasher, Hash, Hasher};

use crate::{AuthSuite, Envelope, Suite, aead::Aead, dsa::Dsa, kdf::Kdf, kem::Kem};

#[test]
fn in_order() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();

    for n in 0..5u8 {
        let ct = send.seal(&[n]).unwrap();
        assert_eq!(recv.open(&ct).unwrap(), [n]);
    }
}

#[test]
fn out_of_order() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();

    let a = send.seal(&[0]).unwrap();
    let b = send.seal(&[1]).unwrap();
    let c = send.seal(&[2]).unwrap();

    assert_eq!(recv.open(&c).unwrap(), [2]);
    assert_eq!(recv.open(&a).unwrap(), [0]);
    assert_eq!(recv.open(&b).unwrap(), [1]);
}

#[test]
fn tagged_out_of_order() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();

    let a = send.seal_tagged(&[0]).unwrap();
    let b = send.seal_tagged(&[1]).unwrap();
    let c = send.seal_tagged(&[2]).unwrap();

    for ((tag, ct), n) in [(c, 2), (a, 0), (b, 1)] {
        let i = lookup(&recv, &tag).unwrap();
        assert_eq!(i, n);
        assert_eq!(recv.open_at(i, &ct).unwrap(), [n as u8]);
    }
}

#[test]
fn other_ek_rejected() {
    let (dk, ek) = ToySuite::keygen(&[7; 32]);
    let (other_dk, _) = ToySuite::keygen(&[8; 32]);

    let (init, _) = ToySuite::open_channel(&ek, &[0; 32], b"sender");
    assert!(ToySuite::accept(&dk, &init).is_some());
    assert!(ToySuite::accept(&other_dk, &init).is_none());
}

#[test]
fn other_channel_is_rejected() {
    let (mut send_a, _) = channel([1; 32]).unwrap();
    let (_, mut recv_b) = channel([2; 32]).unwrap();

    let ct = send_a.seal(b"for a").unwrap();
    assert!(recv_b.open(&ct).is_err());
}

#[test]
fn replay_is_rejected() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();
    let ct = send.seal(b"once").unwrap();

    assert!(recv.open(&ct).is_ok());
    assert!(recv.open(&ct).is_err());
}

#[test]
fn beyond_window_is_rejected() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();
    for _ in 0..ToySuite::WINDOW {
        send.seal(b"burned").unwrap();
    }

    let ct = send.seal(b"too far").unwrap();
    assert!(recv.open(&ct).is_err());
}

#[test]
fn garbage_is_rejected() {
    let (_, mut recv) = channel([1; 32]).unwrap();

    assert!(recv.open(b"garbage ciphertext").is_err());
}

#[test]
fn garbage_does_not_advance() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();
    let ct = send.seal(b"real").unwrap();

    assert!(recv.open(b"garbage ciphertext").is_err());
    assert_eq!(recv.open(&ct).unwrap(), b"real");
}

#[test]
fn burned_index_does_not_stall_window() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();
    send.seal(b"never posted").unwrap();

    for n in 0..3 * ToySuite::WINDOW as u8 {
        let ct = send.seal(&[n]).unwrap();
        assert_eq!(recv.open(&ct).unwrap(), [n]);
    }
}

#[test]
fn tagged_replay_is_rejected() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();
    let (tag, ct) = send.seal_tagged(b"once").unwrap();

    let i = lookup(&recv, &tag).unwrap();
    assert!(recv.open_at(i, &ct).is_ok());
    assert!(recv.open_at(i, &ct).is_err());
}

#[test]
fn tagged_beyond_window_is_rejected() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();
    for _ in 0..ToySuite::WINDOW {
        send.seal(b"burned").unwrap();
    }

    let (tag, ct) = send.seal_tagged(b"too far").unwrap();
    assert!(lookup(&recv, &tag).is_none());
    assert!(recv.open_at(ToySuite::WINDOW, &ct).is_err());
}

#[test]
fn auth_after_messages() {
    let (mut send, mut recv) = channel([1; 32]).unwrap();
    let (sk, vk) = ToyDsa::keygen(&[9; 32]);

    let ct = send.seal(b"before").unwrap();
    assert_eq!(recv.open(&ct).unwrap(), b"before");

    let auth = send.seal_auth(&sk, &vk, &[0; 32]);
    assert_eq!(recv.open_auth(&auth), Some(vk));
}

#[test]
fn auth_other_channel_is_rejected() {
    let (send_a, _) = channel([1; 32]).unwrap();
    let (_, recv_b) = channel([2; 32]).unwrap();
    let (sk, vk) = ToyDsa::keygen(&[9; 32]);

    let auth = send_a.seal_auth(&sk, &vk, &[0; 32]);
    assert!(recv_b.open_auth(&auth).is_none());
}

#[test]
fn auth_wrong_vk_is_rejected() {
    let (send, recv) = channel([1; 32]).unwrap();
    let (sk, _) = ToyDsa::keygen(&[9; 32]);
    let (_, other_vk) = ToyDsa::keygen(&[10; 32]);

    let auth = send.seal_auth(&sk, &other_vk, &[0; 32]);
    assert!(recv.open_auth(&auth).is_none());
}

#[test]
fn auth_tagged_lookup() {
    let (send, recv) = channel([1; 32]).unwrap();
    let (sk, vk) = ToyDsa::keygen(&[9; 32]);

    let (tag, auth) = send.seal_auth_tagged(&sk, &vk, &[0; 32]);
    assert_eq!(tag, recv.expected_auth_tag());
    assert!(lookup(&recv, &tag).is_none());
    assert_eq!(recv.open_auth(&auth), Some(vk));
}

#[test]
fn auth_garbage_is_rejected() {
    let (_, recv) = channel([1; 32]).unwrap();

    assert!(recv.open_auth(b"garbage").is_none());
}

#[test]
fn recover_restores_send_channel() {
    let (_, ek) = ToySuite::keygen(&[7; 32]);
    let (init, mut send) = ToySuite::open_channel(&ek, &[1; 32], b"sender");
    let a = send.seal(b"a").unwrap();
    let b = send.seal(b"b").unwrap();

    let mut recovered = ToySuite::recover(b"sender", &init).unwrap();
    recovered.open(&a).unwrap();
    recovered.open(&b).unwrap();
    let recovered = recovered.into_send();

    assert_eq!(recovered.root(), send.root());
    assert_eq!(recovered.next(), send.next());
}

#[test]
fn recover_other_seed_is_rejected() {
    let (_, ek) = ToySuite::keygen(&[7; 32]);
    let (init, _) = ToySuite::open_channel(&ek, &[1; 32], b"sender");

    assert!(ToySuite::recover(b"other", &init).is_none());
}

#[test]
fn recover_tampered_is_rejected() {
    let (_, ek) = ToySuite::keygen(&[7; 32]);
    let (init, _) = ToySuite::open_channel(&ek, &[1; 32], b"sender");

    let mut bytes = init.to_bytes();
    bytes[1] ^= 1;
    let tampered = crate::Init::<ToySuite>::try_from_bytes(&bytes).unwrap();
    assert!(ToySuite::recover(b"sender", &tampered).is_none());
}

fn lookup(recv: &crate::RecvChannel<ToySuite>, tag: &[u8; 8]) -> Option<u64> {
    recv.expected_tags().find(|(t, _)| t == tag).map(|(_, i)| i)
}

fn channel(m: [u8; 32]) -> Option<(crate::SendChannel<ToySuite>, crate::RecvChannel<ToySuite>)> {
    let (dk, ek) = ToySuite::keygen(&[7; 32]);
    let (init, send) = ToySuite::open_channel(&ek, &m, b"sender");
    let recv = ToySuite::accept(&dk, &init)?;
    Some((send, recv))
}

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
