use crate::{Envelope, dsa::Dsa, tests::fixture::Fixture};

suite_tests!(report);

// Run with `cargo test -- tests::sizes::rust_crypto::report --nocapture` to see the size report
fn report<S: Fixture>() {
    let (_, ek) = S::keygen_seed(&S::kem_seed(7));
    let (init, mut send, _) = S::open_channel_seed(&ek, &S::kem_randomness(1), &[5; 32]);
    let (sk, vk) = S::Dsa::keygen(&S::dsa_seed(9));

    let (tag, msg) = send.seal_tagged(&[]).unwrap();
    let auth = send.seal_auth_seed(&sk, &vk, &S::dsa_randomness(0));

    println!(
        "{}\n public key: {} bytes\n init: {} bytes\n auth: {} bytes\n message overhead: {} bytes (+ plaintext)\n viewing tag: {} bytes",
        std::any::type_name::<S>(),
        ek.as_ref().len(),
        init.to_bytes().unwrap().len(),
        auth.len(),
        msg.len(),
        tag.as_ref().len(),
    );
}
