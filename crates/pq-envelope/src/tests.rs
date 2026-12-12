use crate::{RecvChannel, SendChannel, envelope::Envelope, tests::fixture::Fixture};

mod fixture;

/// Instantiates each generic test for every suite.
macro_rules! suite_tests {
    ($($test:ident),* $(,)?) => {
        mod toy {
            use crate::backend::toy::ToySuite;
            $( #[test] fn $test() { super::$test::<ToySuite>(); } )*
        }

        #[cfg(feature = "rust-crypto")]
        mod rust_crypto {
            use crate::backend::rust_crypto::RustCryptoSuite;
            $( #[test] fn $test() { super::$test::<RustCryptoSuite>(); } )*
        }
    };
}

mod scheme;
#[cfg(feature = "serde")]
mod serde;
mod sizes;

fn channel<S: Fixture>(m: u8) -> Option<(SendChannel<S>, RecvChannel<S>)> {
    let ((send, _), (_, recv)) = duplex::<S>(m)?;
    Some((send, recv))
}

type Halves<S> = (SendChannel<S>, RecvChannel<S>);

fn duplex<S: Fixture>(m: u8) -> Option<(Halves<S>, Halves<S>)> {
    let (dk, ek) = S::keygen_seed(&S::kem_seed(7));
    let (init, send, recv) = S::open_channel_seed(&ek, &S::kem_randomness(m), &[5; 32]);
    let responder = S::accept(&dk, &init)?;
    Some(((send, recv), responder))
}
