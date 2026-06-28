use crate::pczt::Zip32Derivation;
use crate::{Error, Result};

use super::constants::{HARDENED};
use super::types::{ZCashTransactionSigner};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DerivationPath {
    pub purpose: u32,
    pub coin_type: u32,
    pub account: u32,
    pub change: u32,
    pub index: u32,
}

pub fn hardened(value: u32) -> u32 {
    value | HARDENED
}

pub fn is_hardened(value: u32) -> bool {
    value & HARDENED != 0
}

impl DerivationPath {
    pub fn from_zip32_derivation(
        derivation: &Zip32Derivation,
        expected_coin_type: u32,
    ) -> Result<Self> {
        let path = derivation.derivation_path.as_slice();

        if path.len() != 5 {
            return Err(Error::InvalidDerivationPath);
        }

        let purpose = path[0];
        let coin_type = path[1];
        let account = path[2];
        let change = path[3];
        let index = path[4];

        if purpose != hardened(44) {
            return Err(Error::InvalidDerivationPath);
        }

        let expected_coin_type = hardened(expected_coin_type);

        if coin_type != expected_coin_type {
            return Err(Error::InvalidDerivationPath);
        }

        if !is_hardened(account) {
            return Err(Error::InvalidDerivationPath);
        }

        if is_hardened(change) || change > 1 {
            return Err(Error::InvalidDerivationPath);
        }

        if is_hardened(index) {
            return Err(Error::InvalidDerivationPath);
        }

        Ok(Self {
            purpose,
            coin_type,
            account,
            change,
            index,
        })
    }
}

impl ZCashTransactionSigner {
    pub(crate) fn transparent_derivation_path(
        derivation: &Zip32Derivation,
        expected_coin_type: u32,
    ) -> Result<DerivationPath> {
        DerivationPath::from_zip32_derivation(derivation, expected_coin_type)
    }
}
