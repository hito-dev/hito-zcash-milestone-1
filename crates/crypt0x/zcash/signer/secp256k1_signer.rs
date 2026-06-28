use alloc::vec::Vec;

use crate::{Error, Result};

use super::derivation::DerivationPath;
use super::types::ZCashTransactionSigner;
use crate::pczt::Zip32Derivation;

impl ZCashTransactionSigner {
    pub fn derive_transparent_private_key(
        seed: &[u8],
        derivation: &Zip32Derivation,
        expected_coin_type: u32,
    ) -> Result<[u8; 32]> {
        let path = ZCashTransactionSigner::transparent_derivation_path(derivation, expected_coin_type)?;

        Self::derive_private_key_from_seed(seed, &path)
    }

    pub fn derive_private_key_from_seed(seed: &[u8], path: &DerivationPath) -> Result<[u8; 32]> {
        let mut priv_key = [0u8; 32];

        let mut secret =
            libcrypt0_sys::bip32::seed_to_secret(seed).map_err(|_| Error::FailedDerivation)?;

        libcrypt0_sys::bip32::derive_secret_index(&mut secret, path.purpose)
            .map_err(|_| Error::FailedDerivation)?;

        libcrypt0_sys::bip32::derive_secret_index(&mut secret, path.coin_type)
            .map_err(|_| Error::FailedDerivation)?;

        libcrypt0_sys::bip32::derive_secret_index(&mut secret, path.account)
            .map_err(|_| Error::FailedDerivation)?;

        libcrypt0_sys::bip32::derive_secret_index(&mut secret, path.change)
            .map_err(|_| Error::FailedDerivation)?;

        libcrypt0_sys::bip32::derive_secret_index(&mut secret, path.index)
            .map_err(|_| Error::FailedDerivation)?;

        priv_key.copy_from_slice(&secret[0..32]);
        Ok(priv_key)
    }

    pub fn transparent_public_key_compressed(private_key: &[u8]) -> Result<[u8; 33]> {
        libcrypt0_sys::secp256k1::public_key_compressed(private_key)
            .map_err(|_| Error::FailedDerivation)
    }

    pub fn sign_transparent_sighash_der(private_key: &[u8], sighash: &[u8; 32]) -> Result<Vec<u8>> {
        let signature = libcrypt0_sys::secp256k1::sign(private_key, sighash, 0x49)
            .map_err(|_| Error::FailedDerivation)?;

        Ok(signature.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::{derivation::hardened,};
    extern crate std;

    #[test]
    fn test_derive_transparent_public_key_compressed() {
        let seed = [0u8; 64];

        let derivation = DerivationPath {
            purpose: hardened(44),
            coin_type: hardened(0),
            account: hardened(0),
            change: 0,
            index: 0,
        };

        let priv_key =
            ZCashTransactionSigner::derive_private_key_from_seed(&seed, &derivation).unwrap();
        let pub_key = ZCashTransactionSigner::transparent_public_key_compressed(&priv_key).unwrap();

        assert_eq!(priv_key.len(), 32);
        assert_eq!(pub_key.len(), 33);

        assert_eq!(
            libcrypt0_sys::hex::encode(&pub_key),
            "038602ac25974c8a615fdc1c0967c54eb733ac096d702df9611618008b49e6f2a5"
        );
    }

    #[test]
    fn test_derive_transparent_public_key_compressed_zcash_fixture_path() {
        use crate::signer::constants::ZCASH_MAINNET_COIN_TYPE;
        use crate::signer::derivation::hardened;

        let seed = [1u8; 32];

        let derivation = DerivationPath {
            purpose: hardened(44),
            coin_type: hardened(ZCASH_MAINNET_COIN_TYPE), // 133'
            account: hardened(0),
            change: 0,
            index: 0,
        };

        let priv_key =
            ZCashTransactionSigner::derive_private_key_from_seed(&seed, &derivation).unwrap();

        let pub_key = ZCashTransactionSigner::transparent_public_key_compressed(&priv_key).unwrap();

        std::println!("priv_key: {}", libcrypt0_sys::hex::encode(&priv_key));
        std::println!("pub_key:  {}", libcrypt0_sys::hex::encode(&pub_key));

        assert_eq!(priv_key.len(), 32);
        assert_eq!(pub_key.len(), 33);
    }
}
