use alloc::vec;

use crate::{Error, Result};

const SEED_SIZE_BYTES: usize = 64;
const PRIV_KEY_SIZE_BYTES: usize = 32;
const ZCASH_HD_SEED_PERSONALIZATION: &[u8; 16] = b"Zcash_HD_Seed_FP";

#[allow(dead_code)]
pub struct VaultDummy {
    seed: [u8; SEED_SIZE_BYTES],
}

#[allow(dead_code)]
impl VaultDummy {
    pub fn new(seed: [u8; SEED_SIZE_BYTES]) -> Self {
        Self {
            seed,
        }
    }
    pub fn seed(&self) -> [u8; SEED_SIZE_BYTES] {
        self.seed
    }

    pub fn derive_private_key(&self, derivation: &[u32]) -> Result<[u8; PRIV_KEY_SIZE_BYTES]> {
        let mut sk = [0u8; PRIV_KEY_SIZE_BYTES];
        let mut secret = libcrypt0_sys::bip32::seed_to_secret(&self.seed)
            .map_err(|_| Error::FailedDerivation)?;

        for index in &derivation[0..] {
            libcrypt0_sys::bip32::derive_secret_index(&mut secret, *index)
                .map_err(|_| Error::FailedDerivation)?;
        }
        sk.copy_from_slice(&secret[..PRIV_KEY_SIZE_BYTES]);
        Ok(sk)
    }

    pub fn get_seed_fingerprint(&self) -> [u8; 32] {
        let mut slice = vec![];
        slice.push(self.seed.len() as u8);
        slice.extend_from_slice(&self.seed);
        libcrypt0_sys::blake2b::blake2b_256_personalized(
            ZCASH_HD_SEED_PERSONALIZATION, 
            &[&slice]
        )
    }

    fn zero_zoo_seed() -> [u8; SEED_SIZE_BYTES] {
        [0u8; SEED_SIZE_BYTES]
    }
}
