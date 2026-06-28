#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OrchardDigest(pub [u8; 32]);

impl OrchardDigest {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
