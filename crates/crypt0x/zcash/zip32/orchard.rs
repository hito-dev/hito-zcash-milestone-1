use crate::orchard::keys::ZIP32_ORCHARD_PERSONALIZATION;
use crate::{orchard::keys::SpendingKey, Error, Result};

const ORCHARD_CKD_DOMAIN: u8 = 0x81;
const PRF_EXPAND_PERSONALIZATION: &[u8; 16] = b"Zcash_ExpandSeed";

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccountId(u32);

impl AccountId {
    pub const ZERO: AccountId = AccountId(0);

    pub fn try_from_u32(value: u32) -> Result<Self> {
        if value >= (1 << 31) {
            Err(Error::InvalidAccountId(value))
        } else {
            Ok(AccountId(value))
        }
    }

    pub fn from_u32_unchecked(value: u32) -> Self {
        AccountId(value)
    }
}

impl From<AccountId> for u32 {
    fn from(account: AccountId) -> u32 {
        account.0
    }
}

impl From<u32> for AccountId {
    fn from(value: u32) -> Self {
        AccountId(value)
    }
}

#[derive(Debug, Clone)]
pub enum ChildIndex {
    NonHardened(u32),
    Hardened(u32),
}

impl ChildIndex {
    pub fn hardened(index: u32) -> Result<Self> {
        if index >= (1 << 31) {
            return Err(Error::DummyFail);
        }

        Ok(ChildIndex::Hardened(index))
    }

    pub fn non_hardened(index: u32) -> Result<Self> {
        if index >= (1 << 31) {
            return Err(Error::DummyFail);
        }

        Ok(ChildIndex::NonHardened(index))
    }

    pub fn from_index(index: u32) -> Result<Self> {
        if index >= (1 << 31) {
            Self::hardened(index - (1 << 31))
            //Ok(ChildIndex::Hardened(index - (1 << 31)))
        } else {
            Self::non_hardened(index)
            //Ok(ChildIndex::NonHardened(index))
        }
    }

    pub fn is_hardened(&self) -> bool {
        matches!(self, ChildIndex::Hardened(_))
    }

    pub fn zip32_index(&self) -> u32 {
        match self {
            ChildIndex::NonHardened(i) => *i,
            ChildIndex::Hardened(i) => *i | (1 << 31),
        }
    }
}

pub struct HardenedOnlyKey {
    sk: [u8; 32],
    chain_code: [u8; 32],
}

pub struct ExtendedSpendingKey {
    depth: u8,
    #[allow(dead_code)]
    parent_fvk_tag: [u8; 4],
    #[allow(dead_code)]
    child_index: Option<ChildIndex>,
    inner: HardenedOnlyKey,
}

impl HardenedOnlyKey {
    pub fn master(seed: &[u8]) -> Result<Self> {
        if seed.len() < 32 || seed.len() > 252 {
            return Err(Error::InvalidSeedLength);
        }

        let hash = libcrypt0_sys::blake2b::blake2b_512_personalized(
            ZIP32_ORCHARD_PERSONALIZATION,
            &[seed],
        );

        let mut sk = [0u8; 32];
        let mut chain_code = [0u8; 32];

        sk.copy_from_slice(&hash[..32]);
        chain_code.copy_from_slice(&hash[32..64]);

        Ok(Self { sk, chain_code })
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        let mut sk = [0u8; 32];
        let mut chain_code = [0u8; 32];

        sk.copy_from_slice(&bytes[..32]);
        chain_code.copy_from_slice(&bytes[32..64]);

        Self { sk, chain_code }
    }

    pub fn sk_bytes(&self) -> &[u8; 32] {
        &self.sk
    }

    pub fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
    }

    pub fn derive_child(&self, index: &ChildIndex) -> Result<Self> {
        if !index.is_hardened() {
            return Err(Error::NonHardenedDerivationUnsupported);
        }

        let i = index.zip32_index();

        // let mut state = Blake2bParams::new()
        //     .hash_length(64)
        //     .personal(PRF_EXPAND_PERSONALIZATION)
        //     .to_state();

        // // PRF_expand(c_parent, t) = BLAKE2b-512(
        // //     personal = "Zcash_ExpandSeed",
        // //     input = c_parent || t
        // // )
        // state.update(&self.chain_code);

        // // t = [Orchard.CKDDomain] || sk_parent || I2LEOSP_32(i)
        // state.update(&[ORCHARD_CKD_DOMAIN]);
        // state.update(&self.sk);
        // state.update(&i.to_le_bytes());

        let hash = libcrypt0_sys::blake2b::blake2b_512_personalized(
            PRF_EXPAND_PERSONALIZATION,
            &[
                self.chain_code.as_ref(),
                &[ORCHARD_CKD_DOMAIN],
                self.sk.as_ref(),
                &i.to_le_bytes(),
            ],
        );

        // let hash = state.finalize();
        // let bytes = hash.as_bytes();

        let mut child_sk = [0u8; 32];
        let mut child_chain_code = [0u8; 32];

        child_sk.copy_from_slice(&hash[..32]);
        child_chain_code.copy_from_slice(&hash[32..64]);

        let sk = SpendingKey::from_bytes(child_sk);
        if bool::from(sk.is_none()) {
            return Err(Error::InvalidSpendingKey);
        }

        Ok(Self {
            sk: child_sk,
            chain_code: child_chain_code,
        })
    }
}

impl ExtendedSpendingKey {
    pub fn from_path(seed: &[u8], path: &[ChildIndex]) -> Result<Self> {
        let mut xsk = Self::master(seed)?;

        for index in path {
            xsk = xsk.derive_child(index)?;
        }

        Ok(xsk)
    }

    pub fn master(seed: &[u8]) -> Result<Self> {
        if seed.len() < 32 || seed.len() > 252 {
            return Err(Error::InvalidSeedLength);
        }

        let inner = HardenedOnlyKey::master(seed)?;

        let sk = SpendingKey::from_bytes(*inner.sk_bytes());
        if bool::from(sk.is_none()) {
            return Err(Error::InvalidSpendingKey);
        }

        Ok(Self {
            depth: 0,
            parent_fvk_tag: [0; 4],
            child_index: None,
            inner,
        })
    }

    fn derive_child(&self, index: &ChildIndex) -> Result<Self> {
        let depth = self.depth.checked_add(1).ok_or(Error::MaxDerivationDepth)?;

        if !index.is_hardened() {
            return Err(Error::NonHardenedDerivationUnsupported);
        }

        let inner = self.inner.derive_child(index)?;

        let sk = SpendingKey::from_bytes(*inner.sk_bytes());
        if sk.is_none().into() {
            return Err(Error::InvalidSpendingKey);
        }

        Ok(Self {
            depth,
            // Для первого этапа можно оставить нули.
            // Это metadata, на подпись spend auth напрямую не влияет.
            parent_fvk_tag: [0; 4],
            child_index: Some(index.clone()),
            inner,
        })
    }

    pub fn sk(&self) -> SpendingKey {
        SpendingKey::from_bytes(*self.inner.sk_bytes())
            .expect("spending key was checked during derivation")
    }
}
