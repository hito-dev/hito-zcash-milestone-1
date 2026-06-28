use crate::{CryptoError, CRYPT0_OK};

pub fn derive_secret_index(
    secret: &mut [u8],
    index: u32,
) -> Result<(), CryptoError> {
    let result = unsafe {
        crate::ffi::crypt0_bip32_derive_secret_index(
            secret.as_mut_ptr(),
            index,
        )
    };
    if result != CRYPT0_OK {
        return Err(CryptoError::DerivationError);
    }
    Ok(())
}

pub fn seed_to_secret(
    seed: &[u8],
) -> Result<[u8; 64], CryptoError> {
    let mut secret = [0u8; 64];
    let result = unsafe {
        crate::ffi::crypt0_bip32_seed_to_secret(
            seed.as_ptr(),
            secret.as_mut_ptr(),
        )
    };
    if result != CRYPT0_OK {
        return Err(CryptoError::DerivationError);
    }
    Ok(secret)
}