use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Debug, Copy, Eq, PartialEq)]
pub enum Error {
    EndOfInput { needed: usize, remaining: usize },
    TrailingData { remaining: usize },
    ExpectedPcztFormat,
    UnsupportedPcztVersion(u32),
    InvalidPcztEncoding,
    NonCanonicalCompactSize,
    CompactSizeOverflow,
    LengthOverflow,
    Invalid(&'static str),
    Unsupported(&'static str),
    Missing(&'static str),
    InvalidDerivationPath,
    InvalidAccountId(u32),
    InvalidSeedLength,
    InvalidSpendingKey,
    MaxDerivationDepth,
    NonHardenedDerivationUnsupported,
    FailedDerivation,
    SpendIndexOutOfBounds,
    DummyFail,
    InvalidTransparentBundle,
    InvalidTransparentOwnership,
    TransparentSignatureInvalid,
    MissingSaplingDerivation,
    MissingSaplingRandomizer,
    MissingSaplingRk,
    InvalidSaplingOwnership,
    MissingOrchardDerivation,
    MissingOrchardRandomizer,
    InvalidOrchardOwnership,
    InvalidSeedFingerprint,
    UnsupportedShieldedOwnershipValidation,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::EndOfInput { needed, remaining } => {
                write!(
                    f,
                    "unexpected end of input: needed {needed}, remaining {remaining}"
                )
            }
            Error::TrailingData { remaining } => write!(f, "trailing data: {remaining} bytes"),
            Error::ExpectedPcztFormat => f.write_str("input is not a PCZT"),
            Error::UnsupportedPcztVersion(version) => {
                write!(f, "unsupported PCZT version: {version}")
            }
            Error::InvalidPcztEncoding => f.write_str("invalid PCZT encoding"),
            Error::NonCanonicalCompactSize => f.write_str("non-canonical CompactSize encoding"),
            Error::CompactSizeOverflow => f.write_str("CompactSize value is too large"),
            Error::LengthOverflow => f.write_str("length value does not fit this platform"),
            Error::Invalid(message) => f.write_str(message),
            Error::Unsupported(message) => f.write_str(message),
            Error::Missing(message) => f.write_str(message),
            Error::InvalidDerivationPath => f.write_str("invalid derivation path"),
            Error::InvalidAccountId(id) => write!(f, "invalid account ID: {id}"),
            Error::InvalidSeedLength => f.write_str("invalid seed length"),
            Error::InvalidSpendingKey => f.write_str("invalid spending key"),
            Error::MaxDerivationDepth => f.write_str("maximum derivation depth exceeded"),
            Error::NonHardenedDerivationUnsupported => {
                f.write_str("non-hardened derivation is not supported")
            }
            Error::FailedDerivation => f.write_str("key derivation failed"),
            Error::SpendIndexOutOfBounds => f.write_str("orchard spend index out of bounds"),
            Error::DummyFail => f.write_str("operation failed due to dummy data"),
            Error::InvalidTransparentBundle => f.write_str("invalid transparent bundle in PCZT"),
            Error::InvalidTransparentOwnership => f.write_str("invalid transparent ownership"),
            Error::TransparentSignatureInvalid => f.write_str("invalid transparent signature"),
            Error::MissingSaplingDerivation => f.write_str("missing sapling derivation"),
            Error::MissingSaplingRandomizer => f.write_str("missing sapling randomizer"),
            Error::MissingSaplingRk => f.write_str("missing sapling rk"),
            Error::InvalidSaplingOwnership => f.write_str("invalid sapling ownership"),
            Error::MissingOrchardDerivation => f.write_str("missing orchard derivation"),
            Error::MissingOrchardRandomizer => f.write_str("missing orchard randomizer"),
            Error::InvalidOrchardOwnership => f.write_str("invalid orchard ownership"),
            Error::InvalidSeedFingerprint => f.write_str("invalid seed fingerprint"),
            Error::UnsupportedShieldedOwnershipValidation => {
                f.write_str("unsupported shielded ownership validation")
            }
        }
    }
}
