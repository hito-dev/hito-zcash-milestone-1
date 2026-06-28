use crate::zip244::SignatureHash;
use crate::Result;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpendAuthSignature([u8; 64]);

impl SpendAuthSignature {
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

pub trait OrchardSpendAuthorizer {
    fn sign_spend_auth(&self, sighash: &SignatureHash) -> Result<SpendAuthSignature>;
}
