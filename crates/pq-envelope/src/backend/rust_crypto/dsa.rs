use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair};

use crate::dsa::Dsa;

type MlDsa44Params = ml_dsa::MlDsa44;

/// ML-DSA-44 signing with an empty context string.
pub struct MlDsa44;

/// An ML-DSA-44 verifying key alongside its encoding.
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa44VerifyingKey {
    encoded: EncodedVerifyingKey<MlDsa44Params>,
    key: ml_dsa::VerifyingKey<MlDsa44Params>,
}

/// An ML-DSA-44 signature alongside its encoding.
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa44Signature {
    encoded: EncodedSignature<MlDsa44Params>,
    sig: ml_dsa::Signature<MlDsa44Params>,
}

impl Dsa for MlDsa44 {
    const VERIFYING_KEY_LEN: usize = size_of::<EncodedVerifyingKey<MlDsa44Params>>();

    type SigningKey = ml_dsa::SigningKey<MlDsa44Params>;
    type VerifyingKey = MlDsa44VerifyingKey;
    type Signature = MlDsa44Signature;
    type Seed = [u8; 32];
    type Randomness = [u8; 32];

    fn keygen(seed: &Self::Seed) -> (Self::SigningKey, Self::VerifyingKey) {
        let sk = ml_dsa::SigningKey::from_seed(&(*seed).into());
        let vk = MlDsa44VerifyingKey::from(sk.verifying_key());
        (sk, vk)
    }

    fn sign(sk: &Self::SigningKey, msg: &[u8], rnd: &Self::Randomness) -> Self::Signature {
        let sig = sk
            .expanded_key()
            .sign_internal(&[&[0, 0], msg], &(*rnd).into());
        MlDsa44Signature::from(sig)
    }

    fn verify(vk: &Self::VerifyingKey, msg: &[u8], sig: &Self::Signature) -> bool {
        vk.key.verify_with_context(msg, &[], &sig.sig)
    }
}

impl From<ml_dsa::VerifyingKey<MlDsa44Params>> for MlDsa44VerifyingKey {
    fn from(key: ml_dsa::VerifyingKey<MlDsa44Params>) -> Self {
        Self {
            encoded: key.encode(),
            key,
        }
    }
}

impl TryFrom<&[u8]> for MlDsa44VerifyingKey {
    type Error = ml_dsa::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let encoded = EncodedVerifyingKey::<MlDsa44Params>::try_from(bytes)
            .map_err(|_| ml_dsa::Error::new())?;
        Ok(Self::from(ml_dsa::VerifyingKey::decode(&encoded)))
    }
}

impl AsRef<[u8]> for MlDsa44VerifyingKey {
    fn as_ref(&self) -> &[u8] {
        &self.encoded
    }
}

impl From<ml_dsa::Signature<MlDsa44Params>> for MlDsa44Signature {
    fn from(sig: ml_dsa::Signature<MlDsa44Params>) -> Self {
        Self {
            encoded: sig.encode(),
            sig,
        }
    }
}

impl TryFrom<&[u8]> for MlDsa44Signature {
    type Error = ml_dsa::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        ml_dsa::Signature::try_from(bytes).map(Self::from)
    }
}

impl AsRef<[u8]> for MlDsa44Signature {
    fn as_ref(&self) -> &[u8] {
        &self.encoded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_fips204_sign() {
        let (sk, vk) = MlDsa44::keygen(&[9; 32]);
        let msg = b"message";

        let sig = MlDsa44::sign(&sk, msg, &[0; 32]);
        let expected = sk.expanded_key().sign_deterministic(msg, &[]).unwrap();
        assert_eq!(sig.sig, expected);
        assert!(MlDsa44::verify(&vk, msg, &sig));
    }

    #[test]
    fn encodings_round_trip() {
        let (sk, vk) = MlDsa44::keygen(&[9; 32]);
        assert_eq!(vk.as_ref().len(), MlDsa44::VERIFYING_KEY_LEN);
        assert_eq!(MlDsa44VerifyingKey::try_from(vk.as_ref()).unwrap(), vk);

        let sig = MlDsa44::sign(&sk, b"message", &[0; 32]);
        assert_eq!(MlDsa44Signature::try_from(sig.as_ref()).unwrap(), sig);
    }
}
