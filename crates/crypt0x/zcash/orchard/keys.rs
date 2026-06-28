// use orchard::primitives::redpallas::{self, SpendAuth};
use crate::primitives::redpallas::{self, SpendAuth};
use crate::spec::PrfExpand;
use crate::zip32::orchard::ChildIndex;
use crate::zip32::orchard::ExtendedSpendingKey;
use ff::{Field, FromUniformBytes, PrimeField};
use pasta_curves::pallas;
use subtle::{Choice, ConstantTimeEq, CtOption};

use crate::Result;

const ZIP32_PURPOSE: u32 = 32;
pub const ZIP32_ORCHARD_PERSONALIZATION: &[u8; 16] = b"ZcashIP32Orchard";

fn to_scalar(x: [u8; 64]) -> pallas::Scalar {
    pallas::Scalar::from_uniform_bytes(&x)
}

#[derive(Debug, Copy, Clone)]
pub struct SpendingKey([u8; 32]);

impl ConstantTimeEq for SpendingKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_bytes().ct_eq(other.to_bytes())
    }
}

impl SpendingKey {
    /// Constructs an Orchard spending key from uniformly-random bytes.
    ///
    /// Returns `None` if the bytes do not correspond to a valid Orchard spending key.
    pub fn from_bytes(sk: [u8; 32]) -> CtOption<Self> {
        let sk = SpendingKey(sk);
        // If ask = 0, discard this key. We call `derive_inner` rather than
        // `SpendAuthorizingKey::from` here because we only need to know
        // whether ask = 0; the adjustment to potentially negate ask is not
        // needed. Also, `from` would panic on ask = 0.
        let ask = SpendAuthorizingKey::derive_inner(&sk);
        // // If ivk is 0 or ⊥, discard this key.
        // let fvk = (&sk).into();
        // let external_ivk = KeyAgreementPrivateKey::derive_inner(&fvk);
        // let internal_ivk = KeyAgreementPrivateKey::derive_inner(&fvk.derive_internal());
        CtOption::new(sk, !(ask.is_zero()))
    }

    /// Returns the raw bytes of the spending key.
    pub fn to_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the Orchard spending key for the given seed, coin type, and account.
    pub fn from_zip32_seed(seed: &[u8], coin_type: u32, account: u32) -> Result<Self> {
        if coin_type >= (1 << 31) {
            return Err(crate::zcash::Error::InvalidDerivationPath);
        }

        // Call zip32 logic
        let path = [
            ChildIndex::hardened(ZIP32_PURPOSE).unwrap(),
            ChildIndex::hardened(coin_type).unwrap(),
            ChildIndex::hardened(account).unwrap(),
        ];
        ExtendedSpendingKey::from_path(seed, &path).map(|esk| esk.sk())
    }
}

#[derive(Clone)]
pub struct SpendAuthorizingKey(redpallas::SigningKey<SpendAuth>);

impl SpendAuthorizingKey {
    fn derive_inner(sk: &SpendingKey) -> pallas::Scalar {
        to_scalar(PrfExpand::ORCHARD_ASK.with(&sk.0))
    }

    pub fn randomize(&self, randomizer: &pallas::Scalar) -> redpallas::SigningKey<SpendAuth> {
        self.0.randomize(randomizer)
    }
}

impl From<&SpendingKey> for SpendAuthorizingKey {
    fn from(sk: &SpendingKey) -> Self {
        let ask = Self::derive_inner(sk);
        assert!(!bool::from(ask.is_zero()));

        let ret = SpendAuthorizingKey(ask.to_repr().try_into().unwrap());

        if (<[u8; 32]>::from(SpendValidatingKey::from(&ret).0)[31] >> 7) == 1 {
            SpendAuthorizingKey((-ask).to_repr().try_into().unwrap())
        } else {
            ret
        }
    }
}

pub struct SpendValidatingKey(redpallas::VerificationKey<SpendAuth>);

impl From<&SpendAuthorizingKey> for SpendValidatingKey {
    fn from(ask: &SpendAuthorizingKey) -> Self {
        SpendValidatingKey((&ask.0).into())
    }
}
