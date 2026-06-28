use crate::pczt::Pczt;
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HashType(pub u8);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SignatureHash(pub [u8; 32]);

impl SignatureHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub fn signature_hash_for_orchard_action(
    _pczt: &Pczt<'_>,
    _action_index: usize,
    _hash_type: HashType,
) -> Result<SignatureHash> {
    Err(Error::Unsupported(
        "ZIP-244 Orchard signature hashing is not implemented yet",
    ))
}
