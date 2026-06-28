use ff::Field;
use jubjub::Scalar;

use crate::{Error, Result};

const SAPLING_MASTER_PERSONALIZATION: &[u8; 16] = b"ZcashIP32Sapling";
const PRF_EXPAND_PERSONALIZATION: &[u8; 16] = b"Zcash_ExpandSeed";

const HARDENED: u32 = 1 << 31;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChildIndex {
    NonHardened(u32),
    Hardened(u32),
}

impl ChildIndex {
    pub fn from_index(index: u32) -> Option<Self> {
        if index & HARDENED != 0 {
            Some(Self::Hardened(index ^ HARDENED))
        } else {
            Some(Self::NonHardened(index))
        }
    }

    pub fn hardened(index: u32) -> Result<Self> {
        if index >= HARDENED {
            return Err(Error::InvalidDerivationPath);
        }

        Ok(Self::Hardened(index))
    }

    pub fn is_hardened(self) -> bool {
        matches!(self, Self::Hardened(_))
    }

    pub fn raw_index(self) -> u32 {
        match self {
            Self::NonHardened(i) => i,
            Self::Hardened(i) => i | HARDENED,
        }
    }
}

#[derive(Clone)]
pub struct ExpandedSpendingKey {
    pub ask: Scalar,
    pub nsk: Scalar,
    pub ovk: [u8; 32],
}

#[derive(Clone)]
pub struct ExtendedSpendingKey {
    pub depth: u8,
    pub parent_fvk_tag: [u8; 4],
    pub child_index: Option<ChildIndex>,

    pub expsk: ExpandedSpendingKey,
    pub dk: [u8; 32],
    pub chain_code: [u8; 32],
}

impl ExtendedSpendingKey {
    pub fn from_path(seed: &[u8], path: &[ChildIndex]) -> Result<Self> {
        let mut xsk = Self::master(seed)?;

        for index in path {
            xsk = xsk.derive_child(*index)?;
        }

        Ok(xsk)
    }

    pub fn master(seed: &[u8]) -> Result<Self> {
        if seed.len() < 32 || seed.len() > 252 {
            return Err(Error::InvalidSeedLength);
        }

        let i = libcrypt0_sys::blake2b::blake2b_512_personalized(
            SAPLING_MASTER_PERSONALIZATION,
            &[seed],
        );

        let mut sk_m = [0u8; 32];
        let mut chain_code = [0u8; 32];

        sk_m.copy_from_slice(&i[..32]);
        chain_code.copy_from_slice(&i[32..]);

        let expsk = ExpandedSpendingKey {
            ask: to_scalar_sapling(&prf_expand(&sk_m, &[&[0x00]])),
            nsk: to_scalar_sapling(&prf_expand(&sk_m, &[&[0x01]])),
            ovk: truncate_32(&prf_expand(&sk_m, &[&[0x02]])),
        };

        let dk = truncate_32(&prf_expand(&sk_m, &[&[0x10]]));

        if bool::from(expsk.ask.is_zero()) {
            return Err(Error::InvalidSpendingKey);
        }

        // Minimal version: does not check ivk != 0.
        Ok(Self {
            depth: 0,
            parent_fvk_tag: [0; 4],
            child_index: None,
            expsk,
            dk,
            chain_code,
        })
    }

    pub fn derive_child(&self, index: ChildIndex) -> Result<Self> {
        if !index.is_hardened() {
            return Err(Error::NonHardenedDerivationUnsupported);
        }

        let depth = self.depth.checked_add(1).ok_or(Error::MaxDerivationDepth)?;

        let raw_index = index.raw_index();
        let encoded_parent = self.encode_extsk_parts();

        let i = prf_expand(
            &self.chain_code,
            &[&[0x11], &encoded_parent, &raw_index.to_le_bytes()],
        );

        let mut i_l = [0u8; 32];
        let mut i_r = [0u8; 32];

        i_l.copy_from_slice(&i[..32]);
        i_r.copy_from_slice(&i[32..]);

        let i_ask = to_scalar_sapling(&prf_expand(&i_l, &[&[0x13]]));
        let i_nsk = to_scalar_sapling(&prf_expand(&i_l, &[&[0x14]]));

        let ask = self.expsk.ask + i_ask;
        let nsk = self.expsk.nsk + i_nsk;

        let ovk = truncate_32(&prf_expand(&i_l, &[&[0x15], &self.expsk.ovk]));

        let dk = truncate_32(&prf_expand(&i_l, &[&[0x16], &self.dk]));

        if bool::from(ask.is_zero()) {
            return Err(Error::InvalidSpendingKey);
        }

        Ok(Self {
            depth,
            parent_fvk_tag: [0; 4], // minimal version
            child_index: Some(index),
            expsk: ExpandedSpendingKey { ask, nsk, ovk },
            dk,
            chain_code: i_r,
        })
    }

    fn encode_extsk_parts(&self) -> [u8; 128] {
        let mut out = [0u8; 128];

        out[0..32].copy_from_slice(&self.expsk.ask.to_bytes());
        out[32..64].copy_from_slice(&self.expsk.nsk.to_bytes());
        out[64..96].copy_from_slice(&self.expsk.ovk);
        out[96..128].copy_from_slice(&self.dk);

        out
    }
}

fn prf_expand(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 64] {
    // let mut state = Blake2bParams::new()
    //     .hash_length(64)
    //     .personal(PRF_EXPAND_PERSONALIZATION)
    //     .to_state();

    // state.update(key);

    // for part in parts {
    //     state.update(part);
    // }

    let hash = libcrypt0_sys::blake2b::blake2b_512_personalized(
        PRF_EXPAND_PERSONALIZATION,
        &[key, parts.concat().as_slice()],
    );

    // let hash = state.finalize();

    let mut out = [0u8; 64];
    out.copy_from_slice(&hash);
    out
}

fn truncate_32(bytes: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

fn to_scalar_sapling(bytes: &[u8; 64]) -> Scalar {
    Scalar::from_bytes_wide(bytes)
}
