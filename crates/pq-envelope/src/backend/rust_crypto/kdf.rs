use hkdf::Hkdf;
use sha2::Sha256;

use crate::kdf::Kdf;

/// HKDF with SHA-256.
pub struct HkdfSha256;

impl Kdf for HkdfSha256 {
    type Prk = [u8; 32];

    fn extract(salt: &[u8], ikm: &[u8]) -> Self::Prk {
        Hkdf::<Sha256>::extract(Some(salt), ikm).0.into()
    }

    fn expand(prk: &Self::Prk, info: &[&[u8]], out: &mut [u8]) {
        Hkdf::<Sha256>::from_prk(prk)
            .expect("PRK is one hash block")
            .expand_multi_info(info, out)
            .expect("output fits in 255 hash blocks");
    }
}
