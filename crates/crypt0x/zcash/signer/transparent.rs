use crate::pczt::Pczt;
use crate::signer::constants::SIGHASH_ALL;
use crate::signer::sighash::v5::{SignableInput, hash_digest};
use crate::signer::types::{TransparentInputSignature, ZCashTransactionSigner};
use crate::{Error, Result};

impl ZCashTransactionSigner {
    pub fn sign_transparent_input(
        pczt: &Pczt<'_>,
        input_index: usize,
        seed: &[u8],
    ) -> Result<TransparentInputSignature> {
        let input = pczt
            .transparent
            .inputs
            .get(input_index)
            .ok_or(Error::DummyFail)?;

        let (expected_public_key, derivation) = input
            .bip32_derivation
            .iter()
            .next()
            .ok_or(Error::DummyFail)?;

        let private_key =
            ZCashTransactionSigner::derive_transparent_private_key(&seed, derivation, pczt.global.coin_type)?;

        let actual_public_key =
            ZCashTransactionSigner::transparent_public_key_compressed(&private_key)?;

        if actual_public_key.as_slice() != expected_public_key {
            return Err(Error::Invalid(
                "derived public key does not match PCZT public key",
            ));
        }

        let sighash_type = input.sighash_type;

        if sighash_type != SIGHASH_ALL {
            return Err(Error::DummyFail);
        }

        let sighash = hash_digest(pczt, SignableInput::Transparent { input_index, sighash_type })?;

        let mut signature_der =
            ZCashTransactionSigner::sign_transparent_sighash_der(&private_key, &sighash)?;

        // Transparent signature format: DER-encoded ECDSA signature + sighash byte.
        signature_der.push(sighash_type);

        Ok(TransparentInputSignature {
            input_index,
            public_key: actual_public_key,
            signature_der,
            sighash_type,
        })
    }
}
