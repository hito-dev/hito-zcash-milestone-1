use crate::pczt::validate::verify_sapling_spend_ownership_for_coin_type;
use crate::pczt::{Pczt, SaplingSpend, Zip32Derivation};
use crate::signer::sighash::v5::{SignableInput, hash_digest};
use crate::signer::types::{SaplingSpendSignature, ZCashTransactionSigner};
use crate::zip32::sapling::{ChildIndex, ExtendedSpendingKey};
use crate::{Error, Result};

use libcrypt0_sys::rng::Libcrypt0Rng;

use alloc::vec::Vec;
use ff::PrimeField;
use redjubjub::{SigningKey, SpendAuth, VerificationKey};

impl ZCashTransactionSigner {
    pub fn sign_sapling_spend(
        pczt: &Pczt<'_>,
        spend_index: usize,
        seed: &[u8],
    ) -> Result<Option<SaplingSpendSignature>> {
        let spend = pczt
            .sapling
            .spends
            .get(spend_index)
            .ok_or(Error::SpendIndexOutOfBounds)?;

        verify_sapling_spend_ownership_for_coin_type(
            spend,
            pczt.global.coin_type,
            seed,
        )?;

        let Some(ask) = sapling_spend_authorizing_key(spend, seed)? else {
            return Ok(None);
        };

        let sighash = hash_digest(pczt, SignableInput::Shielded)?;
        let signature = sign_sapling_spend_auth(spend, &ask, &sighash)?;

        Ok(Some(SaplingSpendSignature {
            spend_index,
            signature,
        }))
    }
}

fn sapling_spend_authorizing_key(spend: &SaplingSpend, seed: &[u8]) -> Result<Option<SigningKey<SpendAuth>>> {
    if let Some(derivation) = &spend.zip32_derivation {
        return Ok(Some(derive_sapling_ask(derivation, seed)?));
    }

    spend.dummy_ask.map(parse_sapling_ask).transpose()
}

fn derive_sapling_ask(derivation: &Zip32Derivation, seed: &[u8]) -> Result<SigningKey<SpendAuth>> {
    // let master = ExtendedSpendingKey::master(&seed)?;
    let path = parse_zip32_path(derivation)?;
    let spending_key = ExtendedSpendingKey::from_path(&seed, &path)?;

    parse_sapling_ask(spending_key.expsk.ask.to_bytes())
}

fn parse_zip32_path(derivation: &Zip32Derivation) -> Result<Vec<ChildIndex>> {
    derivation
        .derivation_path
        .iter()
        .map(|index| ChildIndex::from_index(*index).ok_or(Error::InvalidDerivationPath))
        .collect()
}

fn parse_sapling_ask(bytes: [u8; 32]) -> Result<SigningKey<SpendAuth>> {
    SigningKey::<SpendAuth>::try_from(bytes).map_err(|_| Error::InvalidSpendingKey)
}

fn sign_sapling_spend_auth(
    spend: &SaplingSpend,
    ask: &SigningKey<SpendAuth>,
    sighash: &[u8; 32],
) -> Result<[u8; 64]> {
    let alpha = spend.alpha.ok_or(Error::InvalidSpendingKey)?;
    let alpha = Option::<jubjub::Scalar>::from(jubjub::Scalar::from_repr(alpha))
        .ok_or(Error::InvalidSpendingKey)?;

    let randomized_key = ask.randomize(&alpha);
    let randomized_public_key = VerificationKey::from(&randomized_key);
    let randomized_public_key_bytes: [u8; 32] = randomized_public_key.into();

    if randomized_public_key_bytes != spend.rk {
        return Err(Error::InvalidSpendingKey);
    }

    let mut rng = Libcrypt0Rng;
    Ok(randomized_key.sign(&mut rng, sighash).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;

    #[test]
    fn sign_sapling_spend_without_derivation_is_rejected() {
        let current_dir = std::env::current_dir().expect("should be able to get current directory");
        let payload_bytes =
            std::fs::read(current_dir.join("pczt/test-data/sapling_to_orchard_unsigned.pczt"))
                .expect("test data file should be present");

        let mut pczt = Pczt::parse(&payload_bytes, &[0u8; 64]).unwrap();
        pczt.sapling.spends[0].zip32_derivation = None;
        let seed = [0u8; 64]; // Replace with actual seed if available
        let err = match ZCashTransactionSigner::sign_sapling_spend(&pczt, 0, &seed) {
            Ok(_) => panic!("sapling spend without derivation should fail"),
            Err(err) => err,
        };

        assert_eq!(err, Error::MissingSaplingDerivation);
    }
}
