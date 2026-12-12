use super::{channel, fixture::Fixture};
use crate::{RecvChannel, SendChannel};

suite_tests!(send_round_trip, recv_round_trip,);

fn send_round_trip<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    send.seal(&[0]).unwrap();

    let mut send: SendChannel<S> = round_trip(&send);
    let ct = send.seal(&[1]).unwrap();
    assert_eq!(recv.open_at(1, &ct).unwrap(), [1]);
}

fn recv_round_trip<S: Fixture>() {
    let (mut send, mut recv) = channel::<S>(1).unwrap();
    let a = send.seal(&[0]).unwrap();
    let b = send.seal(&[1]).unwrap();
    let c = send.seal(&[2]).unwrap();
    assert_eq!(recv.open(&c).unwrap(), [2]);

    let mut restored: RecvChannel<S> = round_trip(&recv);
    assert_eq!(restored, recv);
    assert_eq!(restored.open(&a).unwrap(), [0]);
    assert_eq!(restored.open(&b).unwrap(), [1]);
    assert!(restored.open(&c).is_err());
}

fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) -> T {
    serde_json::from_str(&serde_json::to_string(value).unwrap()).unwrap()
}
