use crate::{
    AuthError, Envelope, Init, OpenError, RecvChannel, Suite,
    dsa::Dsa,
    tests::{channel, duplex, fixture::Fixture},
};

suite_tests!(
    out_of_order,
    tagged_out_of_order,
    other_ek_rejected,
    other_channel_is_rejected,
    replay_is_rejected,
    beyond_window_is_rejected,
    garbage_does_not_advance,
    burned_index_does_not_stall_window,
    tagged_replay_is_rejected,
    tagged_beyond_window_is_rejected,
    auth_after_messages,
    auth_other_channel_is_rejected,
    auth_wrong_vk_is_rejected,
    auth_tagged_lookup,
    interleaved_directions,
    reflection_is_rejected,
    tags_differ_by_direction,
    recover_restores_send_channel,
    recover_reads_replies,
    recover_other_secret_is_rejected,
    recover_tampered_is_rejected,
    init_bytes_round_trip,
    init_bytes_invalid,
);

fn out_of_order<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();

    let a = send.seal(&[0]).unwrap();
    let b = send.seal(&[1]).unwrap();
    let c = send.seal(&[2]).unwrap();

    assert_eq!(recv.open(&c).unwrap(), [2]);
    assert_eq!(recv.open(&a).unwrap(), [0]);
    assert_eq!(recv.open(&b).unwrap(), [1]);
}

fn tagged_out_of_order<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();

    let a = send.seal_tagged(&[0]).unwrap();
    let b = send.seal_tagged(&[1]).unwrap();
    let c = send.seal_tagged(&[2]).unwrap();

    for ((tag, ct), n) in [(c, 2), (a, 0), (b, 1)] {
        let i = lookup(&recv, &tag).unwrap();
        assert_eq!(i, n);
        assert_eq!(recv.open_at(i, &ct).unwrap(), [n as u8]);
    }
}

fn other_ek_rejected<S: Fixture>() {
    let (dk, ek) = S::keygen_seed(&S::kem_seed(7));
    let (other_dk, _) = S::keygen_seed(&S::kem_seed(8));

    let (init, _, _) = S::open_channel_seed(&ek, &S::kem_randomness(0), &[5; 32]);
    assert!(S::accept(&dk, &init).is_some());
    assert!(S::accept(&other_dk, &init).is_none());
}

fn other_channel_is_rejected<S: Fixture>() {
    let (mut send_a, _) = channel::<S>(1).unwrap();
    let (_, mut recv_b) = channel::<S>(2).unwrap();

    let ct = send_a.seal(b"for a").unwrap();
    assert!(matches!(recv_b.open(&ct), Err(OpenError::Decrypt)));
}

fn replay_is_rejected<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    let ct = send.seal(b"once").unwrap();

    assert!(recv.open(&ct).is_ok());
    assert!(matches!(recv.open(&ct), Err(OpenError::Decrypt)));
}

fn beyond_window_is_rejected<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    for _ in 0..S::WINDOW {
        send.seal(b"burned").unwrap();
    }

    let ct = send.seal(b"too far").unwrap();
    assert!(matches!(recv.open(&ct), Err(OpenError::Decrypt)));
}

fn garbage_does_not_advance<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    let ct = send.seal(b"real").unwrap();

    assert!(matches!(
        recv.open(b"garbage ciphertext"),
        Err(OpenError::Decrypt)
    ));
    assert_eq!(recv.open(&ct).unwrap(), b"real");
}

fn burned_index_does_not_stall_window<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    send.seal(b"never posted").unwrap();

    for n in 0..3 * S::WINDOW {
        let ct = send.seal(&n.to_be_bytes()).unwrap();
        assert_eq!(recv.open(&ct).unwrap(), n.to_be_bytes());
    }
}

fn tagged_replay_is_rejected<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    let (tag, ct) = send.seal_tagged(b"once").unwrap();

    let i = lookup(&recv, &tag).unwrap();
    assert!(recv.open_at(i, &ct).is_ok());
    assert!(matches!(recv.open_at(i, &ct), Err(OpenError::UnexpectedIndex(j)) if j == i));
}

fn tagged_beyond_window_is_rejected<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    for _ in 0..S::WINDOW {
        send.seal(b"burned").unwrap();
    }

    let (tag, ct) = send.seal_tagged(b"too far").unwrap();
    assert!(lookup(&recv, &tag).is_none());
    assert!(
        matches!(recv.open_at(S::WINDOW, &ct), Err(OpenError::UnexpectedIndex(i)) if i == S::WINDOW)
    );
}

fn auth_after_messages<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    let (sk, vk) = S::Dsa::keygen(&S::dsa_seed(9));

    let ct = send.seal(b"before").unwrap();
    assert_eq!(recv.open(&ct).unwrap(), b"before");

    let auth = send.seal_auth_seed(&sk, &vk, &S::dsa_randomness(0));
    let opened = recv.open_auth(&auth).unwrap();
    assert_eq!(opened.as_ref(), vk.as_ref());
}

fn auth_other_channel_is_rejected<S: Fixture>() {
    let (send_a, _) = channel::<S>(1).unwrap();
    let (_, recv_b) = channel::<S>(2).unwrap();
    let (sk, vk) = S::Dsa::keygen(&S::dsa_seed(9));

    let auth = send_a.seal_auth_seed(&sk, &vk, &S::dsa_randomness(0));
    assert!(matches!(recv_b.open_auth(&auth), Err(AuthError::Decrypt)));
}

fn auth_wrong_vk_is_rejected<S: Fixture>() {
    let (send, recv) = channel::<S>(1).unwrap();
    let (sk, _) = S::Dsa::keygen(&S::dsa_seed(9));
    let (_, other_vk) = S::Dsa::keygen(&S::dsa_seed(10));

    let auth = send.seal_auth_seed(&sk, &other_vk, &S::dsa_randomness(0));
    assert!(matches!(
        recv.open_auth(&auth),
        Err(AuthError::BadSignature)
    ));
}

fn auth_tagged_lookup<S: Fixture>() {
    let (send, recv) = channel::<S>(1).unwrap();
    let (sk, vk) = S::Dsa::keygen(&S::dsa_seed(9));

    let (tag, auth) = send.seal_auth_tagged_seed(&sk, &vk, &S::dsa_randomness(0));
    assert!(tag == recv.expected_auth_tag());
    assert!(lookup(&recv, &tag).is_none());
    let opened = recv.open_auth(&auth).unwrap();
    assert_eq!(opened.as_ref(), vk.as_ref());
}

fn interleaved_directions<S: Fixture>() {
    let ((mut init_send, mut init_recv), (mut resp_send, mut resp_recv)) = duplex::<S>(1).unwrap();

    for n in 0..3u8 {
        let ping = init_send.seal(&[n]).unwrap();
        assert_eq!(resp_recv.open(&ping).unwrap(), [n]);
        let pong = resp_send.seal(&[n]).unwrap();
        assert_eq!(init_recv.open(&pong).unwrap(), [n]);
    }
}

fn reflection_is_rejected<S: Fixture>() {
    let ((mut init_send, mut init_recv), (mut resp_send, mut resp_recv)) = duplex::<S>(1).unwrap();

    let ct = init_send.seal(b"from initiator").unwrap();
    assert!(matches!(init_recv.open(&ct), Err(OpenError::Decrypt)));

    let ct = resp_send.seal(b"from responder").unwrap();
    assert!(matches!(resp_recv.open(&ct), Err(OpenError::Decrypt)));
}

fn tags_differ_by_direction<S: Fixture>() {
    let ((_, init_recv), (_, resp_recv)) = duplex::<S>(1).unwrap();

    for i in 0..S::WINDOW {
        assert!(init_recv.expected_tag(i) != resp_recv.expected_tag(i));
    }
}

fn recover_restores_send_channel<S: Fixture>() {
    let (_, ek) = S::keygen_seed(&S::kem_seed(7));
    let (init, mut send, _) = S::open_channel_seed(&ek, &S::kem_randomness(1), &[5; 32]);
    let a = send.seal(b"a").unwrap();
    let b = send.seal(b"b").unwrap();

    let (mut recovered, _) = S::recover(&[5; 32], &init).unwrap();
    recovered.open(&a).unwrap();
    recovered.open(&b).unwrap();
    let recovered = recovered.into_send();

    assert_eq!(recovered, send);
}

fn recover_reads_replies<S: Fixture>() {
    let (dk, ek) = S::keygen_seed(&S::kem_seed(7));
    let (init, _, _) = S::open_channel_seed(&ek, &S::kem_randomness(1), &[5; 32]);
    let (mut resp_send, _) = S::accept(&dk, &init).unwrap();
    let ct = resp_send.seal(b"reply").unwrap();

    let (_, mut replies) = S::recover(&[5; 32], &init).unwrap();
    assert_eq!(replies.open(&ct).unwrap(), b"reply");
}

fn recover_other_secret_is_rejected<S: Fixture>() {
    let (_, ek) = S::keygen_seed(&S::kem_seed(7));
    let (init, _, _) = S::open_channel_seed(&ek, &S::kem_randomness(1), &[5; 32]);

    assert!(S::recover(&[6; 32], &init).is_none());
}

fn recover_tampered_is_rejected<S: Fixture>() {
    let (_, ek) = S::keygen_seed(&S::kem_seed(7));
    let (init, _, _) = S::open_channel_seed(&ek, &S::kem_randomness(1), &[5; 32]);

    let mut bytes = init.to_bytes().unwrap();
    bytes[1] ^= 1;
    let tampered = Init::<S>::try_from_bytes(&bytes).unwrap();
    assert!(S::recover(&[5; 32], &tampered).is_none());
}

fn init_bytes_round_trip<S: Fixture>() {
    let (dk, ek) = S::keygen_seed(&S::kem_seed(7));
    let (init, _, _) = S::open_channel_seed(&ek, &S::kem_randomness(8), &[5; 32]);

    let bytes = init.to_bytes().unwrap();
    let parsed = Init::<S>::try_from_bytes(&bytes).unwrap();
    assert_eq!(parsed.to_bytes().unwrap(), bytes);
    assert!(S::accept(&dk, &parsed).is_some());
}

fn init_bytes_invalid<S: Fixture>() {
    // Too short
    assert!(Init::<S>::try_from_bytes(&[0; 10]).is_none());

    // Too long
    assert!(Init::<S>::try_from_bytes(&[0; 10000]).is_none());
}

fn lookup<S: Suite>(recv: &RecvChannel<S>, tag: &S::Tag) -> Option<u64> {
    recv.expected_tags().find(|(t, _)| t == tag).map(|(_, i)| i)
}
